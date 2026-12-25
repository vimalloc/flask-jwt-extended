import math
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from hmac import compare_digest
from json import JSONEncoder
from typing import TYPE_CHECKING, Any

import jwt

from flask_jwt_extended.exceptions import CSRFError, JWTDecodeError
from flask_jwt_extended.typing import ExpiresDelta, Fresh

if TYPE_CHECKING:
    from jwt.types import Options


def _encode_jwt(
    algorithm: str,
    audience: str | Iterable[str],
    claim_overrides: dict,
    csrf: bool,
    expires_delta: ExpiresDelta,
    fresh: Fresh,
    header_overrides: dict,
    identity: Any,
    identity_claim_key: str,
    issuer: str,
    json_encoder: type[JSONEncoder],
    secret: str,
    token_type: str,
    nbf: bool,
) -> str:
    now = datetime.now(UTC)

    if isinstance(fresh, timedelta):
        fresh = datetime.timestamp(now + fresh)

    token_data = {
        "fresh": fresh,
        "iat": now,
        "jti": str(uuid.uuid4()),
        "type": token_type,
        identity_claim_key: identity,
    }

    if nbf:
        token_data["nbf"] = now

    if csrf:
        token_data["csrf"] = str(uuid.uuid4())

    if audience:
        token_data["aud"] = audience

    if issuer:
        token_data["iss"] = issuer

    if expires_delta:
        token_data["exp"] = now + expires_delta

    if claim_overrides:
        token_data.update(claim_overrides)

    return jwt.encode(
        token_data,
        secret,
        algorithm,
        json_encoder=json_encoder,
        headers=header_overrides,
    )


def _decode_jwt(
    algorithms: list,
    allow_expired: bool,
    audience: str | Iterable[str],
    csrf_value: str,
    encoded_token: str,
    identity_claim_key: str,
    issuer: str,
    leeway: int,
    secret: str,
    verify_aud: bool,
    verify_sub: bool,
) -> dict:
    options: Options
    options = {"verify_aud": verify_aud, "verify_sub": verify_sub}
    if allow_expired:
        options["verify_exp"] = False

    # This call verifies the ext, iat, and nbf claims
    # This optionally verifies the exp and aud claims if enabled
    decoded_token = jwt.decode(
        encoded_token,
        secret,
        algorithms=algorithms,
        audience=audience,
        issuer=issuer,
        leeway=leeway,
        options=options,
    )

    # Make sure that any custom claims we expect in the token are present
    if identity_claim_key not in decoded_token:
        raise JWTDecodeError(f"Missing claim: {identity_claim_key}")

    if "type" not in decoded_token:
        decoded_token["type"] = "access"

    if "fresh" not in decoded_token:
        decoded_token["fresh"] = False

    if "jti" not in decoded_token:
        decoded_token["jti"] = None

    _validate_claim_types(decoded_token)

    if csrf_value:
        if "csrf" not in decoded_token:
            raise JWTDecodeError("Missing claim: csrf")
        if not compare_digest(
            decoded_token["csrf"].encode("utf-8", "surrogatepass"),
            csrf_value.encode("utf-8", "surrogatepass"),
        ):
            raise CSRFError("CSRF double submit tokens do not match")

    return decoded_token


def _validate_claim_types(decoded_token: dict) -> None:
    # Reject malformed types for the claims this library interprets itself,
    # so they fail as a decode error instead of crashing later checks or
    # being silently treated as an access token.
    if not isinstance(decoded_token["type"], str):
        raise JWTDecodeError("Invalid claim: type must be a string")

    fresh = decoded_token["fresh"]
    if not isinstance(fresh, bool) and (
        not isinstance(fresh, (int, float)) or not math.isfinite(fresh)
    ):
        raise JWTDecodeError("Invalid claim: fresh must be a boolean or a number")

    if "csrf" in decoded_token and not isinstance(decoded_token["csrf"], str):
        raise JWTDecodeError("Invalid claim: csrf must be a string")
