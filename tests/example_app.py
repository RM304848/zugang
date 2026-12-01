"""A tiny app that uses zugang the way a real app will."""

from __future__ import annotations

from fastapi import Depends, FastAPI

from zugang import Identity, Zugang


def build(tmp_path, env: dict | None = None, host: str = "127.0.0.1", **kw):
    z = Zugang(app="demo", roles=("user", "admin"), store=tmp_path / "demo.sqlite",
               env=env or {}, **kw)
    z.check_startup(host)
    app = FastAPI()
    z.install(app)

    @app.get("/")
    def home(who: Identity = Depends(z.require)):
        return {"user_id": who.user_id, "name": who.name, "external_id": who.external_id,
                "groups": sorted(who.groups), "roles": sorted(who.roles)}

    return app, z
