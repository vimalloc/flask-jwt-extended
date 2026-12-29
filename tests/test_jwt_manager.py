from http import HTTPStatus

from flask import Flask

from flask_jwt_extended import JWTManager, create_access_token, jwt_required
from tests.utils import JWT_SECRET_KEY


def make_app(name):
    app = Flask(name)
    app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY

    @app.route("/protected", methods=["GET"])
    @jwt_required()
    def protected():
        return "protected"

    return app


def test_jwt_manager_without_app_then_init_app():
    jwt_manager = JWTManager()
    app = make_app("factory_app")
    jwt_manager.init_app(app)

    assert app.extensions["flask-jwt-extended"] is jwt_manager

    test_client = app.test_client()
    assert test_client.get("/protected").status_code == HTTPStatus.UNAUTHORIZED

    with app.test_request_context():
        access_token = create_access_token(identity="test_user")

    headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=headers)
    assert response.status_code == HTTPStatus.OK
    assert response.text == "protected"


def test_jwt_manager_init_app_on_two_apps():
    jwt_manager = JWTManager()
    first_app = make_app("first_app")
    second_app = make_app("second_app")
    jwt_manager.init_app(first_app)
    jwt_manager.init_app(second_app)

    for app in (first_app, second_app):
        with app.test_request_context():
            access_token = create_access_token(identity="test_user")

        headers = {"Authorization": f"Bearer {access_token}"}
        response = app.test_client().get("/protected", headers=headers)
        assert response.status_code == HTTPStatus.OK
