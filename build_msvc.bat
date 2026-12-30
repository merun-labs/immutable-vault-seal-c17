@echo off
cl /nologo /O2 /std:c17 /W4 /WX /fp:precise /c src/vault_seal_tu.c /Fo:tu.obj
if errorlevel 1 exit /b 1
cl /nologo /O2 /std:c17 /W4 /WX /fp:precise src/bench_vault.c tu.obj /Fe:bench_vault.exe
if errorlevel 1 exit /b 1
python verify_vault_z3.py
if errorlevel 1 exit /b 1
bench_vault.exe
