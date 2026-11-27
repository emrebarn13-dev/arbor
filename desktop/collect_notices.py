from pathlib import Path
import importlib.metadata as metadata
import shutil
import sys
payload=Path(sys.argv[1]);source=Path(sys.argv[2])
notice=payload/'ThirdPartyNotices';notice.mkdir(parents=True,exist_ok=True)
summary=['Arbor 1.3.0 third-party components','Python runtime, Python libraries, and bundled frontend libraries are distributed under their respective licenses.','No external security scanner binaries are included.','']
for dist in metadata.distributions():
    name=dist.metadata.get('Name','unknown');version=dist.version
    target=notice/('python-'+name);target.mkdir(exist_ok=True)
    (target/'METADATA.txt').write_text(dist.read_text('METADATA') or f'{name} {version}',encoding='utf-8')
    for f in dist.files or []:
        if any('license' in p.lower() or 'copying' in p.lower() or 'notice' in p.lower() for p in f.parts) and dist.locate_file(f).is_file():
            shutil.copyfile(dist.locate_file(f),target/(f.name.replace(':','_')))
    summary.append(f'Python: {name} {version}')
for pkg in (source/'frontend'/'node_modules').glob('**/package.json'):
    import json
    try: data=json.loads(pkg.read_text(encoding='utf-8'))
    except (ValueError,OSError):continue
    if not data.get('name'):continue
    name=data['name'];version=data.get('version','unknown');target=notice/('js-'+name.replace('/','-').replace('@',''))
    target.mkdir(exist_ok=True)
    (target/'package.json').write_text(json.dumps({k:data[k] for k in ['name','version','license','author','repository'] if k in data},indent=2),encoding='utf-8')
    for f in pkg.parent.iterdir():
        if f.is_file() and f.name.lower().startswith(('license','notice','copying','copyright')):shutil.copyfile(f,target/f.name)
    summary.append(f'JavaScript: {name} {version}')
python_license=Path(sys.base_prefix)/'LICENSE.txt'
if python_license.is_file():shutil.copyfile(python_license,notice/'Python-LICENSE.txt')
(payload/'THIRD-PARTY-NOTICES.txt').write_text('\n'.join(summary),encoding='utf-8')
print('Collected third-party metadata and available license notices.')
