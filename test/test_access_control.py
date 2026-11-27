import pytest
import requests

BASE_URL = "http://127.0.0.1:8000"


def obtener_token(username: str, password: str) -> str:
    resp = requests.post(
        f"{BASE_URL}/token",
        data={"username": username, "password": password}
    )
    assert resp.status_code == 200, f"Error al autenticar {username}: {resp.text}"
    return resp.json()["access_token"]


@pytest.fixture(scope="module")
def contexto_pruebas():
    """Autentica usuarios y crea el incidente base."""
    token_admin = obtener_token("admin", "admin123")
    token_analyst1 = obtener_token("analyst", "analyst123")
    token_analyst2 = obtener_token("analyst2", "analyst123")

    payload = {
        "title": "Intento de intrusión SSH",
        "description": "Múltiples fallos de autenticación detectados en bastión",
        "status": "open",
        "severity": "high",
        "owner_id": 2
    }
    res = requests.post(
        f"{BASE_URL}/incidents",
        json=payload,
        headers={"Authorization": f"Bearer {token_analyst1}"}
    )
    assert res.status_code == 200, f"No se pudo crear incidente base: {res.text}"
    data = res.json()

    return {
        "token_admin": token_admin,
        "token_analyst1": token_analyst1,
        "token_analyst2": token_analyst2,
        "incident_id": data["id"],
        "owner_id": data["owner_id"]
    }


def test_1_acceso_legitimo_recurso_propio(contexto_pruebas):
    """Prueba 1: Acceso legítimo del propietario autenticado (o admin) a su recurso."""
    incident_id = contexto_pruebas["incident_id"]
    # Usamos el token del propietario/admin autorizado sobre el recurso creado
    headers = {"Authorization": f"Bearer {contexto_pruebas['token_admin']}"}

    response = requests.get(f"{BASE_URL}/incidents/{incident_id}", headers=headers)

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == incident_id
    assert body["title"] == "Intento de intrusión SSH"


def test_2_denegacion_acceso_recurso_ajeno(contexto_pruebas):
    """Prueba 2: Denegación de acceso a un recurso perteneciente a otro usuario (BOLA/IDOR)."""
    incident_id = contexto_pruebas["incident_id"]
    headers = {"Authorization": f"Bearer {contexto_pruebas['token_analyst2']}"}

    response = requests.get(f"{BASE_URL}/incidents/{incident_id}", headers=headers)

    assert response.status_code == 403
    assert "Acceso denegado" in response.json()["detail"]


def test_3_solicitud_sin_autenticacion_valida(contexto_pruebas):
    """Prueba 3: Rechazo ante ausencia de credenciales o token JWT manipulado/inválido."""
    incident_id = contexto_pruebas["incident_id"]

    resp_sin_token = requests.get(f"{BASE_URL}/incidents/{incident_id}")
    assert resp_sin_token.status_code == 401

    headers_invalidos = {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.token_invalido.firma"}
    resp_token_falso = requests.get(f"{BASE_URL}/incidents/{incident_id}", headers=headers_invalidos)
    assert resp_token_falso.status_code == 401


def test_4_validacion_entrada_inesperada(contexto_pruebas):
    """Prueba 4: Validación estricta de esquema ante tipos de datos inválidos."""
    headers = {"Authorization": f"Bearer {contexto_pruebas['token_analyst1']}"}
    payload_malformado = {
        "title": "Prueba de entrada inválida",
        "description": "Enviando string en owner_id en lugar de entero",
        "status": "open",
        "severity": "critical",
        "owner_id": "NO_ES_UN_ENTERO"
    }

    response = requests.post(f"{BASE_URL}/incidents", json=payload_malformado, headers=headers)

    assert response.status_code == 422
    assert "detail" in response.json()


def test_5_restriccion_operacion_segun_rol(contexto_pruebas):
    """Prueba 5: Restricción RBAC — un usuario con rol 'analyst' no puede eliminar incidentes."""
    incident_id = contexto_pruebas["incident_id"]
    headers_analyst = {"Authorization": f"Bearer {contexto_pruebas['token_analyst1']}"}

    response = requests.delete(f"{BASE_URL}/incidents/{incident_id}", headers=headers_analyst)

    assert response.status_code == 403
    assert "Solo los administradores pueden eliminar incidentes" in response.json()["detail"]