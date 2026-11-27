from sqlalchemy.orm import Session
from . import models, schemas


# Crear incidente
def create_incident(db: Session, incident: schemas.IncidentCreate, owner_id: int):
    db_incident = models.Incident(
        title=incident.title,
        description=incident.description,
        status=incident.status,
        severity=incident.severity,
        owner_id=owner_id
    )

    db.add(db_incident)
    db.commit()
    db.refresh(db_incident)

    return db_incident


# Obtener todos los incidentes
def get_incidents(db: Session, skip: int = 0, limit: int = 100):
    return db.query(models.Incident).offset(skip).limit(limit).all()


# Obtener incidente por ID
def get_incident(db: Session, incident_id: int):
    return (
        db.query(models.Incident)
        .filter(models.Incident.id == incident_id)
        .first()
    )


# Actualizar incidente
def update_incident(
    db: Session,
    incident_id: int,
    updated_incident: schemas.IncidentCreate
):
    incident = get_incident(db, incident_id)

    if incident:
        incident.title = updated_incident.title
        incident.description = updated_incident.description
        incident.status = updated_incident.status
        incident.severity = updated_incident.severity

        db.commit()
        db.refresh(incident)

    return incident


# Eliminar incidente
def delete_incident(db: Session, incident_id: int):
    incident = get_incident(db, incident_id)

    if incident:
        db.delete(incident)
        db.commit()

    return incident

# Buscar usuario por username
def get_user_by_username(
    db: Session,
    username: str
):
    return (
        db.query(models.User)
        .filter(models.User.username == username)
        .first()
    )


# Crear usuario
def create_user(
    db: Session,
    username: str,
    password: str,
    role: str
):
    user = models.User(
        username=username,
        password=password,
        role=role
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user