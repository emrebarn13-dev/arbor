"""Frozen local backend and static Next.js frontend; no repository code is run."""
import os
import sys
from pathlib import Path

if __name__ == '__main__':
    import multiprocessing
    multiprocessing.freeze_support()
    if len(sys.argv)>1 and sys.argv[1]=='scan':
        from app.cli import main
        raise SystemExit(main(sys.argv[2:]))
    import uvicorn
    from fastapi import Request, HTTPException
    from fastapi.staticfiles import StaticFiles
    from app.main import app
    from secrets import compare_digest
    port = int(os.environ['ARBOR_DESKTOP_PORT'])
    config = uvicorn.Config(app, host='127.0.0.1', port=port, access_log=False, log_level='warning',log_config=None)
    server = uvicorn.Server(config)

    @app.post('/api/desktop/shutdown')
    async def shutdown(request: Request):
        expected=os.environ.get('ARBOR_INSTANCE_ID','')
        if not expected or not compare_digest(request.headers.get('x-arbor-instance',''),expected):
            raise HTTPException(403,'Invalid desktop instance')
        server.should_exit=True
        return {'status':'stopping'}

    frontend = Path(getattr(sys,'_MEIPASS',Path(__file__).parent))/'frontend'
    app.mount('/', StaticFiles(directory=frontend,html=True),name='frontend')
    server.run()
