from http import HTTPStatus

import pytest
from flask import Flask, jsonify

from flask_jwt_extended import JWTManager, create_access_token, jwt_required
from tests.utils import JWT_SECRET_KEY, get_jwt_manager


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY
    app.config["JWT_TOKEN_LOCATION"] = ["query_string"]
    JWTManager(app)

    @app.route("/protected", methods=["GET"])
    @jwt_required()
    def access_protected():
        return jsonify(foo="bar")

    return app


def test_default_query_parameter(app):
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    url = f"/protected?jwt={access_token}"
    response = test_client.get(url)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_query_string_value_prefix(app):
    app.config["JWT_QUERY_STRING_VALUE_PREFIX"] = "bearer "
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    # Valid string prefix
    url = f"/protected?jwt=bearer {access_token}"
    response = test_client.get(url)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}

    # Invalid string prefix
    url = f"/protected?jwt={access_token}"
    response = test_client.get(url)
    error_msg = (
        "Invalid value for query parameter 'jwt'. "
        "Expected the value to start with 'bearer '"
    )
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert response.get_json() == {"msg": error_msg}


def test_custom_query_parameter(app):
    app.config["JWT_QUERY_STRING_NAME"] = "foo"
    test_client = app.test_client()

    with app.test_request_context():
        access_token = create_access_token("username")

    # Ensure 'default' query parameters no longer work
    url = f"/protected?jwt={access_token}"
    response = test_client.get(url)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": "Missing 'foo' query parameter"}

    # Ensure new query_string does work
    url = f"/protected?foo={access_token}"
    response = test_client.get(url)
    assert response.status_code == HTTPStatus.OK
    assert response.get_json() == {"foo": "bar"}


def test_missing_query_parameter(app):
    test_client = app.test_client()
    jwt_manager = get_jwt_manager(app)

    with app.test_request_context():
        access_token = create_access_token("username")

    # Ensure omitting the query parameter returns an error
    response = test_client.get("/protected")
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": "Missing 'jwt' query parameter"}

    # Ensure headers don't work
    access_headers = {"Authorization": f"Bearer {access_token}"}
    response = test_client.get("/protected", headers=access_headers)
    assert response.status_code == HTTPStatus.UNAUTHORIZED
    assert response.get_json() == {"msg": "Missing 'jwt' query parameter"}

    # Test custom response works
    @jwt_manager.unauthorized_loader
    def custom_response(err_str):
        return jsonify(msg=err_str), 201

    response = test_client.get("/protected")
    assert response.status_code == HTTPStatus.CREATED
    assert response.get_json() == {"msg": "Missing 'jwt' query parameter"}
