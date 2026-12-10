from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from functools import wraps
from re import split
from typing import Any, TypeVar, cast

from flask import current_app, g, request
from werkzeug.exceptions import BadRequest

from flask_jwt_extended.config import config
from flask_jwt_extended.exceptions import (
    CSRFError,
    FreshTokenRequired,
    InvalidHeaderError,
    InvalidQueryParamError,
    NoAuthorizationError,
    UserLookupError,
)
from flask_jwt_extended.internal_utils import (
    custom_verification_for_token,
    has_user_lookup,
    user_lookup,
    verify_token_not_blocklisted,
    verify_token_type,
)
from flask_jwt_extended.utils import decode_token, get_unverified_jwt_headers

LocationType = str | Sequence | None

_F = TypeVar("_F", bound=Callable[..., Any])
_AUTH_HEADER_PART_COUNT = 2


def _verify_token_is_fresh(jwt_header: dict, jwt_data: dict) -> None:
    fresh = jwt_data["fresh"]
    if isinstance(fresh, bool):
        if not fresh:
            raise FreshTokenRequired("Fresh token required", jwt_header, jwt_data)
    else:
        now = datetime.timestamp(datetime.now(UTC))
        if fresh < now:
            raise FreshTokenRequired("Fresh token required", jwt_header, jwt_data)


def verify_jwt_in_request(
    optional: bool = False,
    fresh: bool = False,
    refresh: bool = False,
    locations: LocationType | None = None,
    verify_type: bool = True,
    skip_revocation_check: bool = False,
) -> tuple[dict, dict] | None:
    """
    Verify that a valid JWT is present in the request, unless ``optional=True`` in
    which case no JWT is also considered valid.

    :param optional:
        If ``True``, do not raise an error if no JWT is present in the request.
        Defaults to ``False``.

    :param fresh:
        If ``True``, require a JWT marked as ``fresh`` in order to be verified.
        Defaults to ``False``.

    :param refresh:
        If ``True``, requires a refresh JWT to access this endpoint. If ``False``,
        requires an access JWT to access this endpoint. Defaults to ``False``

    :param locations:
        A location or list of locations to look for the JWT in this request, for
        example ``'headers'`` or ``['headers', 'cookies']``. Defaults to ``None``
        which indicates that JWTs will be looked for in the locations defined by the
        ``JWT_TOKEN_LOCATION`` configuration option.

    :param verify_type:
        If ``True``, the token type (access or refresh) will be checked according
        to the ``refresh`` argument. If ``False``, type will not be checked and both
        access and refresh tokens will be accepted.

    :param skip_revocation_check:
        If ``True``, revocation status of the token will be *not* checked. If ``False``,
        revocation status of the token will be checked.

    :return:
        A tuple containing the jwt_header and the jwt_data if a valid JWT is
        present in the request. If ``optional=True`` and no JWT is in the request,
        ``None`` will be returned instead. Raise an exception if an invalid JWT
        is in the request.
    """
    if request.method in config.exempt_methods and not optional:
        g._jwt_extended_jwt = {}  # noqa: SLF001
        g._jwt_extended_jwt_header = {}  # noqa: SLF001
        g._jwt_extended_jwt_user = {"loaded_user": None}  # noqa: SLF001
        g._jwt_extended_jwt_location = None  # noqa: SLF001
        return None

    try:
        jwt_data, jwt_header, jwt_location = _decode_jwt_from_request(
            locations,
            fresh,
            refresh=refresh,
            verify_type=verify_type,
            skip_revocation_check=skip_revocation_check,
        )

    except NoAuthorizationError:
        if not optional:
            raise
        g._jwt_extended_jwt = {}  # noqa: SLF001
        g._jwt_extended_jwt_header = {}  # noqa: SLF001
        g._jwt_extended_jwt_user = {"loaded_user": None}  # noqa: SLF001
        g._jwt_extended_jwt_location = None  # noqa: SLF001
        return None

    # Save these at the very end so that they are only saved in the requet
    # context if the token is valid and all callbacks succeed
    g._jwt_extended_jwt_user = _load_user(jwt_header, jwt_data)  # noqa: SLF001
    g._jwt_extended_jwt_header = jwt_header  # noqa: SLF001
    g._jwt_extended_jwt = jwt_data  # noqa: SLF001
    g._jwt_extended_jwt_location = jwt_location  # noqa: SLF001

    return jwt_header, jwt_data


def jwt_required(
    optional: bool = False,
    fresh: bool = False,
    refresh: bool = False,
    locations: LocationType | None = None,
    verify_type: bool = True,
    skip_revocation_check: bool = False,
) -> Callable[[_F], _F]:
    """
    A decorator to protect a Flask endpoint with JSON Web Tokens.

    Any route decorated with this will require a valid JWT to be present in the
    request (unless optional=True, in which case no JWT is also valid) before the
    endpoint can be called.

    :param optional:
        If ``True``, allow the decorated endpoint to be accessed if no JWT is present in
        the request. Defaults to ``False``.

    :param fresh:
        If ``True``, require a JWT marked with ``fresh`` to be able to access this
        endpoint. Defaults to ``False``.

    :param refresh:
        If ``True``, requires a refresh JWT to access this endpoint. If ``False``,
        requires an access JWT to access this endpoint. Defaults to ``False``.

    :param locations:
        A location or list of locations to look for the JWT in this request, for
        example ``'headers'`` or ``['headers', 'cookies']``. Defaults to ``None``
        which indicates that JWTs will be looked for in the locations defined by the
        ``JWT_TOKEN_LOCATION`` configuration option.

    :param verify_type:
        If ``True``, the token type (access or refresh) will be checked according
        to the ``refresh`` argument. If ``False``, type will not be checked and both
        access and refresh tokens will be accepted.

    :param skip_revocation_check:
        If ``True``, revocation status of the token will be *not* checked. If ``False``,
        revocation status of the token will be checked.
    """

    def wrapper(fn: _F) -> _F:
        @wraps(fn)
        def decorator(*args: Any, **kwargs: Any) -> Any:
            verify_jwt_in_request(
                optional, fresh, refresh, locations, verify_type, skip_revocation_check
            )
            return current_app.ensure_sync(fn)(*args, **kwargs)

        return cast("_F", decorator)

    return wrapper


def _load_user(jwt_header: dict, jwt_data: dict) -> dict | None:
    if not has_user_lookup():
        return None

    identity = jwt_data[config.identity_claim_key]
    user = user_lookup(jwt_header, jwt_data)
    if user is None:
        error_msg = f"user_lookup returned None for {identity}"
        raise UserLookupError(error_msg, jwt_header, jwt_data)
    return {"loaded_user": user}


def _decode_jwt_from_headers() -> tuple[str, None]:
    header_name = config.header_name
    header_type = config.header_type

    # Verify we have the auth header
    auth_header = request.headers.get(header_name, "").strip().strip(",")
    if not auth_header:
        raise NoAuthorizationError(f"Missing {header_name} Header")

    # Make sure the header is in a valid format that we are expecting, ie
    # <HeaderName>: <HeaderType(optional)> <JWT>.
    #
    # Also handle the fact that the header that can be comma delimited, ie
    # <HeaderName>: <field> <value>, <field> <value>, etc...
    if header_type:
        field_values = split(r",\s*", auth_header)
        jwt_headers = [s for s in field_values if s and s.split()[0] == header_type]
        if len(jwt_headers) != 1:
            msg = (
                f"Missing '{header_type}' type in '{header_name}' header. "
                f"Expected '{header_name}: {header_type} <JWT>'"
            )
            raise NoAuthorizationError(msg)

        parts = jwt_headers[0].split()
        if len(parts) != _AUTH_HEADER_PART_COUNT:
            msg = (
                f"Bad {header_name} header. "
                f"Expected '{header_name}: {header_type} <JWT>'"
            )
            raise InvalidHeaderError(msg)

        encoded_token = parts[1]
    else:
        parts = auth_header.split()
        if len(parts) != 1:
            msg = f"Bad {header_name} header. Expected '{header_name}: <JWT>'"
            raise InvalidHeaderError(msg)

        encoded_token = parts[0]

    return encoded_token, None


def _decode_jwt_from_cookies(refresh: bool) -> tuple[str, str | None]:
    if refresh:
        cookie_key = config.refresh_cookie_name
        csrf_header_key = config.refresh_csrf_header_name
        csrf_field_key = config.refresh_csrf_field_name
    else:
        cookie_key = config.access_cookie_name
        csrf_header_key = config.access_csrf_header_name
        csrf_field_key = config.access_csrf_field_name

    encoded_token = request.cookies.get(cookie_key)
    if not encoded_token:
        raise NoAuthorizationError(f'Missing cookie "{cookie_key}"')

    if config.cookie_csrf_protect and request.method in config.csrf_request_methods:
        csrf_value = request.headers.get(csrf_header_key, None)
        if not csrf_value and config.csrf_check_form:
            csrf_value = request.form.get(csrf_field_key, None)
        if not csrf_value:
            raise CSRFError("Missing CSRF token")
    else:
        csrf_value = None

    return encoded_token, csrf_value


def _decode_jwt_from_query_string() -> tuple[str, None]:
    param_name = config.query_string_name
    prefix = config.query_string_value_prefix

    value = request.args.get(param_name)
    if not value:
        raise NoAuthorizationError(f"Missing '{param_name}' query paramater")

    if not value.startswith(prefix):
        raise InvalidQueryParamError(
            f"Invalid value for query parameter '{param_name}'. "
            f"Expected the value to start with '{prefix}'"
        )

    encoded_token = value[len(prefix) :]
    return encoded_token, None


def _decode_jwt_from_json(refresh: bool) -> tuple[str, None]:
    if not request.is_json:
        raise NoAuthorizationError("Invalid content-type. Must be application/json.")

    token_key = config.refresh_json_key if refresh else config.json_key

    try:
        json_data = request.json
    except BadRequest:
        json_data = None

    # The body may be any JSON value (a list, a string, a number...), not only
    # an object. Treat anything that is not an object as "no token here" so the
    # other token locations are still tried.
    encoded_token = json_data.get(token_key) if isinstance(json_data, dict) else None
    if not encoded_token:
        raise NoAuthorizationError(f'Missing "{token_key}" key in json data.')

    return encoded_token, None


def _decode_jwt_from_request(
    locations: LocationType,
    fresh: bool,
    refresh: bool = False,
    verify_type: bool = True,
    skip_revocation_check: bool = False,
) -> tuple[dict, dict, str]:

    errors = []
    decoded_token = None
    locations = locations or config.token_location
    if isinstance(locations, str):
        locations = [locations]

    # Try to find the token from any specified locations. It only needs to exist in one
    # location to be valid (not every location).
    for location in locations:
        try:
            decoded_token, jwt_header, jwt_location = _decode_token(location, refresh)
            break
        except NoAuthorizationError as e:
            errors.append(str(e))

    if not decoded_token:
        error_msg = _no_valid_token_msg(locations, errors)
        raise NoAuthorizationError(error_msg)

    if verify_type:
        verify_token_type(decoded_token, refresh)

    if fresh:
        _verify_token_is_fresh(jwt_header, decoded_token)

    if not skip_revocation_check:
        verify_token_not_blocklisted(jwt_header, decoded_token)

    custom_verification_for_token(jwt_header, decoded_token)

    return decoded_token, jwt_header, jwt_location


def _decode_token(location: str, refresh: bool) -> tuple[dict, dict, str]:
    decode_function = _get_decode_function(location, refresh)
    encoded_token, csrf_token = decode_function()
    decoded_token = decode_token(encoded_token, csrf_token)
    jwt_header = get_unverified_jwt_headers(encoded_token)
    return decoded_token, jwt_header, location


def _get_decode_function(location: str, refresh: bool) -> Callable:
    decode_functions = {
        "cookies": lambda: _decode_jwt_from_cookies(refresh),
        "headers": _decode_jwt_from_headers,
        "json": lambda: _decode_jwt_from_json(refresh),
        "query_string": _decode_jwt_from_query_string,
    }

    try:
        return decode_functions[location]
    except KeyError as e:
        raise RuntimeError(f"'{e.args[0]}' is not a valid location") from e


def _no_valid_token_msg(locations: Sequence[str], errors: list[str]) -> str:
    if len(locations) == 1:
        return errors[0]

    return (
        f"Missing JWT in {', '.join(locations[:-1])} or {locations[-1]} "
        f"({'; '.join(errors)})"
    )
