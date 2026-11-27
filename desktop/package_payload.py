from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import sys
payload=Path(sys.argv[1]);embedded=Path(sys.argv[2]);portable=Path(sys.argv[3])
files=sorted(p for p in payload.rglob('*') if p.is_file())
for output,with_root in [(embedded,False),(portable,True)]:
    with ZipFile(output,'w',ZIP_DEFLATED,compresslevel=6) as archive:
        for p in files:
            relative=p.relative_to(payload)
            archive.write(p,Path('Arbor')/relative if with_root else relative)
print(f'Packaged {len(files)} files into embedded payload and portable ZIP.')
