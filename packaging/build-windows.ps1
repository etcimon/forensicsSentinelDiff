# Build a portable one-file executable. Run in an elevated or normal developer shell.
python -m pip install --user "psutil>=5.9,<7" "pyinstaller>=6.10,<7"
pyinstaller --noconfirm --clean --onefile --name sentineldiff `
  --hidden-import psutil --collect-submodules psutil --hidden-import sqlite_query_log --hidden-import service_resolver `
  ..\sentineldiff.py
# Result: dist\sentineldiff.exe
