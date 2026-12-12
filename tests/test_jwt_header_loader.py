from http import HTTPStatus

import pytest
from flask import Flask, jsonify

from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    get_jwt_header,
    get_unverified_jwt_headers,
    jwt_required,
)
from tests.utils import JWT_SECRET_KEY, get_jwt_manager, make_headers


@pytest.fixture
def app():
    app = Flask(__name__)
    app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY
    JWTManager(app)

    @app.route("/protected", methods=["GET"])
    @jwt_required()
    def get_claims():
        return jsonify(get_jwt_header())

    @app.route("/protected2", methods=["GET"])
    @jwt_required(refresh=True)
    def get_refresh_claims():
        return jsonify(get_jwt_header())

    return app


def test_jwt_headers_in_access_token(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return {"foo": "bar"}

    with app.test_request_context():
        access_token = create_access_token("username")

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json().get("foo") == "bar"
    assert response.status_code == HTTPStatus.OK


def test_non_serializable_headers(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return app

    with pytest.raises(TypeError), app.test_request_context():
        create_access_token("username")


def test_jwt_headers_in_refresh_token(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return {"foo": "bar"}

    with app.test_request_context():
        refresh_token = create_refresh_token("username")

    test_client = app.test_client()
    response = test_client.get("/protected2", headers=make_headers(refresh_token))
    assert response.get_json().get("foo") == "bar"
    assert response.status_code == HTTPStatus.OK


def test_jwt_header_in_refresh_token_specified_at_creation(app):
    with app.test_request_context():
        refresh_token = create_refresh_token(
            "username", additional_headers={"foo": "bar"}
        )

    test_client = app.test_client()
    response = test_client.get("/protected2", headers=make_headers(refresh_token))
    assert response.get_json().get("foo") == "bar"
    assert response.status_code == HTTPStatus.OK


def test_jwt_header_in_access_token_specified_at_creation(app):
    with app.test_request_context():
        access_token = create_access_token(
            "username", additional_headers={"foo": "bar"}
        )

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json().get("foo") == "bar"
    assert response.status_code == HTTPStatus.OK


def test_jwt_header_in_access_token_specified_at_creation_override(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return {"ping": "pong"}

    with app.test_request_context():
        access_token = create_access_token(
            "username", additional_headers={"foo": "bar"}
        )

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json().get("foo") == "bar"
    assert response.status_code == HTTPStatus.OK


def test_jwt_header_in_refresh_token_specified_at_creation_override(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return {"ping": "pong"}

    with app.test_request_context():
        access_token = create_refresh_token(
            "username", additional_headers={"foo": "bar"}
        )

    test_client = app.test_client()
    response = test_client.get("/protected2", headers=make_headers(access_token))
    assert response.get_json().get("foo") == "bar"
    assert response.status_code == HTTPStatus.OK


def test_additional_headers_do_not_modify_loader_result(app):
    jwt = get_jwt_manager(app)
    loader_headers = {"foo": "bar"}

    # The loader may hand back a dict it keeps, for example a cached result.
    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return loader_headers

    with app.test_request_context():
        create_access_token("username", additional_headers={"kid": "other"})

        # Headers passed for one token must not end up in later tokens.
        assert loader_headers == {"foo": "bar"}
        header = get_unverified_jwt_headers(create_access_token("username"))
        assert "kid" not in header


def test_additional_headers_loader_returning_none(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_headers_loader
    def add_jwt_headers(identity):
        return None

    with app.test_request_context():
        header = get_unverified_jwt_headers(create_access_token("username"))
        assert header["alg"] == "HS256"
