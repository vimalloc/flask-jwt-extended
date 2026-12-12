from http import HTTPStatus

import pytest
from flask import Flask, jsonify

from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_jwt,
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
        return jsonify(get_jwt())

    @app.route("/protected2", methods=["GET"])
    @jwt_required(refresh=True)
    def get_refresh_claims():
        return jsonify(get_jwt())

    return app


def test_additional_claims_in_access_token(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(identity):
        return {"foo": "bar"}

    with app.test_request_context():
        access_token = create_access_token("username")

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json()["foo"] == "bar"
    assert response.status_code == HTTPStatus.OK


def test_non_serializable_claims(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(identity):
        return app

    with pytest.raises(TypeError), app.test_request_context():
        create_access_token("username")


def test_token_from_complex_object(app):
    class TestObject:
        def __init__(self, username):
            self.username = username

    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(test_obj):
        return {"username": test_obj.username}

    @jwt.user_identity_loader
    def add_identity(test_obj):
        return test_obj.username

    with app.test_request_context():
        access_token = create_access_token(TestObject("username"))

        # Make sure the changes appear in the token
        decoded_token = decode_token(access_token)
        assert decoded_token["sub"] == "username"
        assert decoded_token["username"] == "username"

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json()["username"] == "username"
    assert response.status_code == HTTPStatus.OK


def test_additional_claims_in_refresh_token(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(identity):
        return {"foo": "bar"}

    with app.test_request_context():
        refresh_token = create_refresh_token("username")

    test_client = app.test_client()
    response = test_client.get("/protected2", headers=make_headers(refresh_token))
    assert response.get_json()["foo"] == "bar"
    assert response.status_code == HTTPStatus.OK


def test_additional_claims_in_refresh_token_specified_at_creation(app):
    with app.test_request_context():
        refresh_token = create_refresh_token(
            "username", additional_claims={"foo": "bar"}
        )

    test_client = app.test_client()
    response = test_client.get("/protected2", headers=make_headers(refresh_token))
    assert response.get_json()["foo"] == "bar"
    assert response.status_code == HTTPStatus.OK


def test_additional_claims_in_access_token_specified_at_creation(app):
    with app.test_request_context():
        access_token = create_access_token("username", additional_claims={"foo": "bar"})

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json()["foo"] == "bar"
    assert response.status_code == HTTPStatus.OK


def test_addition_claims_merge(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(identity):
        return {"default": "value"}

    with app.test_request_context():
        access_token = create_access_token("username", additional_claims={"foo": "bar"})

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json()["foo"] == "bar"
    assert response.get_json()["default"] == "value"
    assert response.status_code == HTTPStatus.OK


def test_addition_claims_merge_tie_goes_to_create_access_token(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(identity):
        return {"default": "value"}

    with app.test_request_context():
        access_token = create_access_token(
            "username", additional_claims={"default": "foo"}
        )

    test_client = app.test_client()
    response = test_client.get("/protected", headers=make_headers(access_token))
    assert response.get_json()["default"] == "foo"
    assert response.status_code == HTTPStatus.OK


def test_additional_claims_do_not_modify_loader_result(app):
    jwt = get_jwt_manager(app)
    loader_claims = {"role": "viewer"}

    # The loader may hand back a dict it keeps, for example a cached result.
    @jwt.additional_claims_loader
    def add_claims(identity):
        return loader_claims

    with app.test_request_context():
        admin_token = create_access_token(
            "username", additional_claims={"role": "admin"}
        )
        assert decode_token(admin_token)["role"] == "admin"

        # Claims passed for one token must not end up in later tokens.
        assert loader_claims == {"role": "viewer"}
        assert decode_token(create_access_token("username"))["role"] == "viewer"


def test_additional_claims_loader_returning_none(app):
    jwt = get_jwt_manager(app)

    @jwt.additional_claims_loader
    def add_claims(identity):
        return None

    with app.test_request_context():
        assert decode_token(create_access_token("username"))["sub"] == "username"
