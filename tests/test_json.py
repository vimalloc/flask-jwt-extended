from http import HTTPStatus

import pytest
from flask import Flask, jsonify

from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    jwt_required,
)
from tests.utils import JWT_SECRET_KEY, get_jwt_manager


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY
    app.config["JWT_TOKEN_LOCATION"] = "json"
    JWTManager(app)

    @app.route("/protected", methods=["POST"])
    @jwt_required()
    def access_protected():
        return jsonify(foo="bar")

    @app.route("/refresh", methods=["POST"])
    @jwt_required(refresh=True)
    def refresh_protected():
        return jsonify(foo="bar")

    return app


def test_content_type(app):
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")
        refresh_token = create_refresh_token("username")

    data = {"access_token": access_token}
    response = test_client.post("/protected", data=data)
    expected_json = {"msg": "Invalid content-type. Must be application/json."}
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == expected_json

    data = {"refresh_token": refresh_token}
    response = test_client.post("/refresh", data=data)
    expected_json = {"msg": "Invalid content-type. Must be application/json."}
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == expected_json


def test_custom_body_key(app):
    app.config["JWT_JSON_KEY"] = "Foo"
    app.config["JWT_REFRESH_JSON_KEY"] = "Bar"
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")
        refresh_token = create_refresh_token("username")

    # Ensure 'default' keys no longer work
    data = {"access_token": access_token}
    response = test_client.post("/protected", json=data)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": 'Missing "Foo" key in json data.'}

    data = {"refresh_token": refresh_token}
    response = test_client.post("/refresh", json=data)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": 'Missing "Bar" key in json data.'}

    # Ensure new keys do work
    data = {"Foo": access_token}
    response = test_client.post("/protected", json=data)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    data = {"Bar": refresh_token}
    response = test_client.post("/refresh", json=data)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_missing_keys(app):
    test_client = app.test_client()
    jwt_manager = get_jwt_manager(app)
    headers = {"content-type": "application/json"}

    # Ensure 'default' no json response
    response = test_client.post("/protected", headers=headers)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": 'Missing "access_token" key in json data.'}

    # Test custom no json response
    @jwt_manager.unauthorized_loader
    def custom_response(err_str):
        return jsonify(foo="bar"), 201

    response = test_client.post("/protected", headers=headers)
    assert response.status_code == HTTPStatus.CREATED
    assert response.get_json() == {"foo": "bar"}


@pytest.mark.parametrize("body", [[1, 2], "token", 1, 1.5, True])
def test_non_object_json_body(app, body):
    test_client = app.test_client()

    response = test_client.post("/protected", json=body)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": 'Missing "access_token" key in json data.'}


def test_non_object_json_body_falls_back_to_other_locations():
    app = Flask(__name__)
    app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY
    app.config["JWT_TOKEN_LOCATION"] = ["json", "headers"]
    JWTManager(app)

    @app.route("/protected", methods=["POST"])
    @jwt_required()
    def access_protected():
        return jsonify(foo="bar")

    @app.route("/optional", methods=["POST"])
    @jwt_required(optional=True)
    def optional_protected():
        return jsonify(foo="bar")

    test_client = app.test_client()
    with app.test_request_context():
        access_token = create_access_token("username")

    headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.post("/protected", json=[1, 2], headers=headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    response = test_client.post("/optional", json=[1, 2])
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_defaults(app):
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")
        refresh_token = create_refresh_token("username")

    data = {"access_token": access_token}
    response = test_client.post("/protected", json=data)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    data = {"refresh_token": refresh_token}
    response = test_client.post("/refresh", json=data)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_custom_content_type(app):
    test_client = app.test_client()
    content_type = "application/json;charset=UTF-8"

    with app.test_request_context():
        access_token = create_access_token("username")
        refresh_token = create_refresh_token("username")

    data = {"access_token": access_token}
    response = test_client.post("/protected", json=data, content_type=content_type)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    data = {"refresh_token": refresh_token}
    response = test_client.post("/refresh", json=data, content_type=content_type)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}
