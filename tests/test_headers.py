from http import HTTPStatus

import pytest
from flask import Flask, jsonify

from flask_jwt_extended import JWTManager, create_access_token, jwt_required
from tests.utils import JWT_SECRET_KEY, get_jwt_manager


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY
    JWTManager(app)

    @app.route("/protected", methods=["GET"])
    @jwt_required()
    def access_protected():
        return jsonify(foo="bar")

    return app


def test_default_headers(app):
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    # Ensure other authorization types don't work
    access_headers = {"Authorization": "Basic basiccreds"}
    response = test_client.get("/protected", headers=access_headers)
    error_msg = (
        "Missing 'Bearer' type in 'Authorization' header. "
        "Expected 'Authorization: Bearer <JWT>'"
    )
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": error_msg}

    # Ensure default headers work
    access_headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure default headers work with multiple field values
    access_headers = {"Authorization": f"Bearer {access_token}, Basic creds"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure default headers work with multiple field values in any position
    access_headers = {"Authorization": f"Basic creds, Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


@pytest.mark.parametrize("scheme", ["bearer", "BEARER", "BeArEr"])
def test_header_type_is_case_insensitive(app, scheme):
    # RFC 9110, Section 11.6.2: the authentication scheme is a
    # case-insensitive token, so any casing of "Bearer" must work.
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    access_headers = {"Authorization": f"{scheme} {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Also when combined with other field values
    access_headers = {"Authorization": f"Basic creds, {scheme} {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_duplicate_header_type_with_different_casing_fails(app):
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    access_headers = {
        "Authorization": f"Bearer {access_token}, bearer {access_token}"
    }
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.UNAUTHORIZED


def test_custom_header_type_is_case_insensitive(app):
    app.config["JWT_HEADER_TYPE"] = "JWT"
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    access_headers = {"Authorization": f"jwt {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_header_with_trailing_spaces_and_commas(app):
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    access_headers = {"Authorization": f"Bearer {access_token},   "}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_custom_header_name(app):
    app.config["JWT_HEADER_NAME"] = "Foo"
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    # Ensure 'default' headers no longer work
    access_headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": "Missing Foo Header"}

    # Ensure new headers do work
    access_headers = {"Foo": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure new headers work with multiple field values
    access_headers = {"Foo": f"Bearer {access_token}, Basic randomcredshere"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure new headers work with multiple field values in any position
    access_headers = {"Foo": f"Basic randomcredshere, Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_custom_header_type(app):
    app.config["JWT_HEADER_TYPE"] = "JWT"
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    # Ensure 'default' headers no longer work
    access_headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    error_msg = (
        "Missing 'JWT' type in 'Authorization' header. "
        "Expected 'Authorization: JWT <JWT>'"
    )
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": error_msg}

    # Ensure new headers do work
    access_headers = {"Authorization": f"JWT {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure new headers work with multiple field values
    access_headers = {"Authorization": f"JWT {access_token}, Basic creds"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure new headers work with multiple field values in any position
    access_headers = {"Authorization": f"Basic creds, JWT {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure new headers without a type also work
    app.config["JWT_HEADER_TYPE"] = ""
    access_headers = {"Authorization": access_token}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Ensure header with too many parts fails
    app.config["JWT_HEADER_TYPE"] = ""
    access_headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    expected_json = {"msg": "Bad Authorization header. Expected 'Authorization: <JWT>'"}
    assert response.get_json() == expected_json
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


def test_missing_headers(app):
    test_client = app.test_client()
    jwt_manager = get_jwt_manager(app)

    # Ensure 'default' no headers response
    response = test_client.get("/protected", headers=None)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": "Missing Authorization Header"}

    # Test custom no headers response
    @jwt_manager.unauthorized_loader
    def custom_response(err_str):
        return jsonify(foo="bar"), 201

    response = test_client.get("/protected", headers=None)
    assert response.status_code == HTTPStatus.CREATED
    assert response.get_json() == {"foo": "bar"}


def test_header_without_jwt(app):
    test_client = app.test_client()

    access_headers = {"Authorization": "Bearer "}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.get_json() == {
        "msg": "Bad Authorization header. Expected 'Authorization: Bearer <JWT>'"
    }


def test_custom_error_msg_key(app):
    app.config["JWT_ERROR_MESSAGE_KEY"] = "message"
    response = app.test_client().get("/protected", headers=None)
    assert response.get_json() == {"message": "Missing Authorization Header"}
