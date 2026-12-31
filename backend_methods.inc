    def normalize_hash(self, value):
        if not value:
            return ''
        text = str(value)
        for part in re.split(r'[,;\s]+', text):
            if part.upper().startswith('SHA256='):
                return part.split('=', 1)[1].lower()
        if re.fullmatch(r'[0-9a-fA-F]{64}', text.strip()):
            return text.strip().lower()
        return ''

    def backend_process(self, obj):
        proc = dict(obj.get('process') or {})
        pid = obj.get('pid') or proc.get('pid') or 0
        proc['pid'] = pid
        live = self.procinfo(pid) if pid else {'pid': pid}
        merged = dict(live)
        merged.update({k: v for k, v in proc.items() if v not in (None, '', [])})
        merged['pid'] = pid
        sha = self.normalize_hash(proc.get('sha256') or proc.get('exe_sha256') or obj.get('hashes') or proc.get('hashes'))
        if sha:
            merged['exe_sha256'] = sha
        return merged

    def backend_socket_row(self, obj):
        raw = dict(obj.get('socket') or {})
        proto = str(raw.get('protocol') or obj.get('protocol') or 'tcp').lower()
        sh = raw.get('source_ip') or raw.get('local_host') or ''
        sp = int(raw.get('source_port') or raw.get('local_port') or 0)
        dh = raw.get('destination_ip') or raw.get('remote_host') or ''
        dp = int(raw.get('destination_port') or raw.get('remote_port') or 0)
        if not dh and raw.get('remote'):
            dh, dp = split_ep(raw.get('remote'))
        if not sh and raw.get('local'):
            sh, sp = split_ep(raw.get('local'))
        local = raw.get('local') or (f'{sh}:{sp}' if sh else '')
        remote = raw.get('remote') or (f'{dh}:{dp}' if dh else '')
        unique = obj.get('backend_event_id') or obj.get('record_id') or hashlib.sha256((jdump(obj) + nowiso()).encode()).hexdigest()[:16]
        key = f"backend|{obj.get('source')}|{unique}"
        return {
            'key': key, 'protocol': proto, 'local': local, 'remote': remote,
            'local_host': sh, 'local_port': sp, 'remote_host': dh, 'remote_port': dp,
            'status': 'BACKEND_CONNECT', 'pid': obj.get('pid') or 0,
            'process': self.backend_process(obj)
        }

    def ingest_backend_object(self, obj):
        et = obj.get('event_type')
        proc = self.backend_process(obj)
        if et == 'process_create':
            exe = proc.get('exe') or proc.get('image') or ''
            identity = proc.get('exe_sha256') or exe.lower() or proc.get('name') or 'unknown'
            descriptor = {'identity': identity, 'exe': exe, 'name': proc.get('name') or os.path.basename(exe)}
            self.object_category_event('process_image_identity', descriptor, 80, 'novel_process_image', 'warning',
                                       {'process': proc, 'backend': {'source': obj.get('source'), 'event_type': et}})
        elif et == 'driver_load':
            image = obj.get('driver', {}).get('image') or proc.get('exe') or obj.get('image') or ''
            sha = self.normalize_hash(obj.get('driver', {}).get('sha256') or obj.get('hashes') or obj.get('driver', {}).get('hashes'))
            descriptor = {'identity': sha or image.lower(), 'image': image, 'sha256': sha}
            sigstatus = (obj.get('driver') or {}).get('signature_status') or obj.get('signature_status')
            severity = 'critical' if sigstatus and str(sigstatus).lower() not in ('valid', 'trusted') else 'warning'
            self.object_category_event('driver_image_identity', descriptor, 110, 'novel_driver_image', severity,
                                       {'driver': obj.get('driver') or {'image': image, 'sha256': sha, 'signature_status': sigstatus},
                                        'backend': {'source': obj.get('source'), 'event_type': et}})

    def ingest_backend_event(self, obj):
        if not isinstance(obj, dict) or not obj.get('source') or not obj.get('event_type'):
            return 0
        obj.setdefault('ts', nowiso())
        et = obj.get('event_type')
        if et == 'heartbeat':
            health = self.load_json(self.basedir / 'backend-health.json', {})
            health[obj['source']] = {'ts': obj.get('ts'), 'ingested_ts': nowiso(), 'version': obj.get('version')}
            self.save_json(self.basedir / 'backend-health.json', health)
            return 0
        category_key = None
        if et == 'network_connect':
            row = self.backend_socket_row(obj)
            payload = self.process_new_socket(row, backend_event=obj)
            category_key = ((payload or {}).get('primary') or {}).get('id')
        elif et in ('process_create', 'driver_load'):
            self.ingest_backend_object(obj)
        self.sink.insert_backend_event(obj, category_key=category_key)
        return 1

    def ingest_spool(self):
        offsets = self.load_json(self.basedir / 'spool-offsets.json', {})
        ingested = 0
        for path in sorted(self.spooldir.glob('*.jsonl')):
            try:
                size = path.stat().st_size
                key = path.name
                offset = int(offsets.get(key, 0) or 0)
                if offset > size:
                    offset = 0
                with path.open('rb') as f:
                    f.seek(offset)
                    data = f.read()
                if not data:
                    continue
                complete = len(data) if data.endswith(b'\n') else data.rfind(b'\n') + 1
                if complete <= 0:
                    continue
                for line in data[:complete].splitlines():
                    try:
                        ingested += self.ingest_backend_event(json.loads(line.decode('utf-8', 'replace')))
                    except Exception as e:
                        self.logline({'event': 'spool_parse_error', 'severity': 'warning', 'file': key, 'error': str(e), 'line': line[:500].decode('utf-8', 'replace')})
                offsets[key] = offset + complete
            except Exception as e:
                self.logline({'event': 'spool_read_error', 'severity': 'warning', 'file': str(path), 'error': str(e)})
        if ingested or self.debug:
            self.save_json(self.basedir / 'spool-offsets.json', offsets)
        return ingested

