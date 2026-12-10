# PyInstaller : pyinstaller sshvault.spec  ->  dist/sshvault(.exe)
a = Analysis(['app.py'], datas=[('static', 'static')], hiddenimports=[])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name='sshvault', console=True, upx=False)
