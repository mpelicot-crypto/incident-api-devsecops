from fastapi import FastAPI

from .database import engine
from .database import Base
from fastapi import Depends
from sqlalchemy.orm import Session

from .database import SessionLocal
from . import schemas
from . import crud

from . import models

from fastapi import HTTPException
from .security import get_current_user

import logging
import os
from fastapi import FastAPI, Depends, HTTPException
# ... tus demás imports ...

os.makedirs("evidencias_pruebas", exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | [TRACE-INTERNA] | %(message)s",
    handlers=[
        logging.FileHandler("evidencias_pruebas/traza_interna.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("incident_api_trace")

app = FastAPI(
    title="Incident Management API",
    version="1.0"
)

from fastapi.security import OAuth2PasswordRequestForm

from .security import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user
)

app = FastAPI(
    title="Incident Management API",
    version="1.0"
)


Base.metadata.create_all(bind=engine)

db = SessionLocal()

admin = crud.get_user_by_username(
    db,
    "admin"
)

if not admin:
    crud.create_user(
        db,
        "admin",
        hash_password("admin123"),
        "admin"
    )

analyst = crud.get_user_by_username(
    db,
    "analyst"
)

if not analyst:
    crud.create_user(
        db,
        "analyst",
        hash_password("analyst123"),
        "analyst"
    )

analyst2 = crud.get_user_by_username(
    db,
    "analyst2"
)

if not analyst2:
    crud.create_user(
        db,
        "analyst2",
        hash_password("analyst123"),
        "analyst"
    )    

db.close()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/")
def home():
    return {
        "message": "API funcionando correctamente"
    }

@app.post("/token")
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    user = crud.get_user_by_username(
        db,
        form_data.username
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Usuario incorrecto"
        )

    if not verify_password(
        form_data.password,
        user.password
    ):
        raise HTTPException(
            status_code=401,
            detail="Contraseña incorrecta"
        )

    token = create_access_token(
        {
            "sub": user.username,
            "role": user.role
        }
    )

    return {
        "access_token": token,
        "token_type": "bearer"
    }

@app.post("/incidents", response_model=schemas.IncidentResponse)
def create_incident(
    incident: schemas.IncidentCreate,
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    db_user = crud.get_user_by_username(db, user["username"])
    return crud.create_incident(db, incident, owner_id=db_user.id)


@app.get("/incidents", response_model=list[schemas.IncidentResponse])
def get_incidents(
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    if user["role"] == "admin":
        return crud.get_incidents(db)
    db_user = crud.get_user_by_username(db, user["username"])
    return db.query(models.Incident).filter(models.Incident.owner_id == db_user.id).all()

@app.get("/incidents/{incident_id}", response_model=schemas.IncidentResponse)
def read_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    db_incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if db_incident is None:
        raise HTTPException(status_code=404, detail="Incidente no encontrado")

    db_user = crud.get_user_by_username(db, user["username"])
    if user["role"] != "admin" and db_incident.owner_id != db_user.id:
        raise HTTPException(status_code=403, detail="Acceso denegado: no eres el propietario de este incidente")

    return db_incident


@app.put("/incidents/{incident_id}", response_model=schemas.IncidentResponse)
def update_incident(
    incident_id: int,
    incident: schemas.IncidentCreate,
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    db_incident = crud.get_incident(db, incident_id)
    if not db_incident:
        raise HTTPException(status_code=404, detail="Incidente no encontrado")

    db_user = crud.get_user_by_username(db, user["username"])
    if user["role"] != "admin" and db_incident.owner_id != db_user.id:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado: no eres el propietario de este incidente"
        )

    return crud.update_incident(
        db,
        incident_id,
        incident
    )

@app.delete("/incidents/{incident_id}")
def delete_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    logger.info(f"1. ENTRADA HTTP: DELETE /incidents/{incident_id}")
    logger.info("2. SESION BD ABIERTA: SessionLocal asignada para transacción")
    logger.info(f"3. IDENTIDAD JWT EXTRAIDA: sub='{user['username']}', role='{user['role']}'")

    if user["role"] != "admin":
        logger.warning(f"4. VERIFICACION RBAC DENEGADA: rol '{user['role']}' != 'admin' -> HTTP 403")
        raise HTTPException(
            status_code=403,
            detail="Solo los administradores pueden eliminar incidentes"
        )

    logger.info("4. VERIFICACION RBAC APROBADA: rol 'admin' autorizado")
    resultado = crud.delete_incident(db, incident_id)
    logger.info(f"5. OPERACION SENSIBLE EJECUTADA: crud.delete_incident(id={incident_id}) completado")
    return resultado

@app.put("/incidents/{incident_id}")
def update_incident(
    incident_id: int,
    incident: schemas.IncidentCreate,
    db: Session = Depends(get_db)
):
    return crud.update_incident(
        db,
        incident_id,
        incident
    )

from fastapi import HTTPException

from .security import (
    verify_password,
    create_access_token,
    hash_password
)

from . import models

@app.get("/users/me")
def read_users_me(
    current_user: dict = Depends(get_current_user)
):
    return current_user