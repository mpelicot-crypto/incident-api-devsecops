import requests

BASE_URL = "http://127.0.0.1:8000"


def get_token(username: str, password: str) -> str:
    res = requests.post(f"{BASE_URL}/token", data={"username": username, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_regresion_bola_update_negativa():
    """Prueba negativa: analyst2 intenta modificar un incidente ajeno -> 403 Forbidden"""
    token_owner = get_token("analyst", "analyst123")
    token_attacker = get_token("analyst2", "analyst123")

    create_res = requests.post(
        f"{BASE_URL}/incidents",
        json={
            "title": "Fuga de credenciales",
            "description": "Detectado en repositorio publico",
            "status": "Open",
            "severity": "Critical"
        },
        headers={"Authorization": f"Bearer {token_owner}"}
    )
    assert create_res.status_code == 200
    incident_id = create_res.json()["id"]

    attack_res = requests.put(
        f"{BASE_URL}/incidents/{incident_id}",
        json={
            "title": "Alterado por atacante",
            "description": "Manipulacion no autorizada",
            "status": "Closed",
            "severity": "Low"
        },
        headers={"Authorization": f"Bearer {token_attacker}"}
    )
    assert attack_res.status_code == 403
    assert "no eres el propietario" in attack_res.json()["detail"]


def test_regresion_bola_update_positiva():
    """Prueba positiva: el propietario legitimo actualiza su propio incidente -> 200 OK"""
    token_owner = get_token("analyst", "analyst123")

    create_res = requests.post(
        f"{BASE_URL}/incidents",
        json={
            "title": "Escaneo de puertos interno",
            "description": "Trafico anomalo en subred DMZ",
            "status": "Open",
            "severity": "Medium"
        },
        headers={"Authorization": f"Bearer {token_owner}"}
    )
    assert create_res.status_code == 200
    incident_id = create_res.json()["id"]

    update_res = requests.put(
        f"{BASE_URL}/incidents/{incident_id}",
        json={
            "title": "Escaneo de puertos contenido",
            "description": "IP bloqueada en firewall perimetral",
            "status": "Resolved",
            "severity": "Medium"
        },
        headers={"Authorization": f"Bearer {token_owner}"}
    )
    assert update_res.status_code == 200
    assert update_res.json()["status"] == "Resolved"


def test_regresion_get_incidents_sin_auth_negativa():
    """Prueba negativa: cliente sin token intenta listar incidentes -> 401 Unauthorized"""
    res = requests.get(f"{BASE_URL}/incidents")
    assert res.status_code == 401


def test_regresion_get_incidents_con_auth_positiva():
    """Prueba positiva: analista autenticado consulta solo sus incidentes -> 200 OK"""
    token_owner = get_token("analyst", "analyst123")
    res = requests.get(
        f"{BASE_URL}/incidents",
        headers={"Authorization": f"Bearer {token_owner}"}
    )
    assert res.status_code == 200
    assert isinstance(res.json(), list)
