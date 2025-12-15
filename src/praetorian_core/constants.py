from datetime import timedelta

from auto_name_enum import AutoNameEnum, auto


# 1M days seems reasonable. If this code is being used in 3000 years...well, good luck!
VITAM_AETERNUM: timedelta = timedelta(days=1000000)

REFRESH_EXPIRATION_CLAIM = "rf_exp"
IS_REGISTRATION_TOKEN_CLAIM = "is_ert"
IS_RESET_TOKEN_CLAIM = "is_prt"
RESERVED_CLAIMS = {
    "iat",
    "exp",
    "jti",
    "id",
    "rls",
    REFRESH_EXPIRATION_CLAIM,
    IS_REGISTRATION_TOKEN_CLAIM,
    IS_RESET_TOKEN_CLAIM,
}


class HashScheme(AutoNameEnum):
    PBKDF2_SHA256 = auto()
    PBKDF2_SHA512 = auto()
    BCRYPT = auto()
    SCRYPT = auto()
    ARGON2 = auto()


class JWTAlgorithm(AutoNameEnum):
    HS256 = auto()


class JWTPlaces(AutoNameEnum):
    HEADER = auto()
    COOKIE = auto()


class AccessType(AutoNameEnum):
    ACCESS = auto()
    REFRESH = auto()
    REGISTER = auto()
    RESET = auto()


DEFAULT_USER_CLASS_VALIDATION_METHOD: str = "is_valid"

DEFAULT_HASH_AUTOUPDATE: bool = False
DEFAULT_HASH_AUTOTEST: bool = False
DEFAULT_HASH_SCHEME: HashScheme = HashScheme.PBKDF2_SHA512
DEFAULT_HASH_ALLOWED_SCHEMES: list[HashScheme] = [e for e in HashScheme]
DEFAULT_HASH_DEPRECATED_SCHEMES: list[HashScheme] = []

DEFAULT_JWT_ALGORITHM: JWTAlgorithm = JWTAlgorithm.HS256
DEFAULT_JWT_ALLOWED_ALGORITHMS: list[JWTAlgorithm] = [e for e in JWTAlgorithm]
DEFAULT_JWT_ACCESS_LIFESPAN: timedelta = timedelta(minutes=15)
DEFAULT_JWT_REFRESH_LIFESPAN: timedelta = timedelta(days=30)
DEFAULT_JWT_PLACES: list[JWTPlaces] = [e for e in JWTPlaces]
DEFAULT_JWT_COOKIE_NAME: str = "access_token"
DEFAULT_JWT_HEADER_NAME: str = "Authorization"
DEFAULT_JWT_HEADER_TYPE: str = "Bearer"

DEFAULT_EMAIL_CONFIRMATION_SUBJECT: str = "Please confirm you registration"
DEFAULT_EMAIL_CONFIRMATION_LIFESPAN: timedelta = timedelta(minutes=15)
DEFAULT_EMAIL_RESET_SUBJECT: str = "Password reset requested"
DEFAULT_EMAIL_RESET_LIFESPAN: timedelta = timedelta(minutes=15)
