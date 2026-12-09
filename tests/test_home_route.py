from app import create_app


def test_home_route_returns_ok():
    app = create_app()
    client = app.test_client()

    response = client.get("/")
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "running"
