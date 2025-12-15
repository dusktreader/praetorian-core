from datetime import timedelta
from importlib import resources
from typing import Callable, Any, Self

from buzz import require_condition
from pydantic import BaseModel, AnyHttpUrl, EmailStr, model_validator
from snick import dedent, unwrap

from praetorian_core import constants
from praetorian_core.logger import logger
from praetorian_core.protos import UserClassProto
from praetorian_core.exceptions import PraetorianCoreException


def _load_template(name: str) -> str:
    with PraetorianCoreException.handle_errors(f"couldn't email template for {name}"):
        return resources.files(f"{__package__}.templates").joinpath(f"{name}.html").read_text()


class PraetorianCoreConfig(BaseModel):
    secret_key: str
    roles_disabled: bool = False
    is_testing: bool = False
    user_class: type[UserClassProto]
    user_class_validation_method: str = constants.DEFAULT_USER_CLASS_VALIDATION_METHOD
    is_blacklisted: Callable[[str], bool] | None = None
    encode_jwt_token_hook: Callable[[dict[str, Any]], None] | None = None
    refresh_jwt_token_hook: Callable[[dict[str, Any]], None] | None = None

    hash_autoupdate: bool = constants.DEFAULT_HASH_AUTOUPDATE
    hash_autotest: bool = constants.DEFAULT_HASH_AUTOTEST
    hash_scheme: constants.HashScheme = constants.DEFAULT_HASH_SCHEME
    hash_allowed_schemes: list[constants.HashScheme] = constants.DEFAULT_HASH_ALLOWED_SCHEMES
    hash_deprecated_schemes: list[constants.HashScheme] = constants.DEFAULT_HASH_DEPRECATED_SCHEMES

    jwt_algorithm: constants.JWTAlgorithm = constants.DEFAULT_JWT_ALGORITHM
    jwt_allowed_algorithms: list[constants.JWTAlgorithm] = constants.DEFAULT_JWT_ALLOWED_ALGORITHMS
    jwt_access_lifespan: timedelta = constants.DEFAULT_JWT_ACCESS_LIFESPAN
    jwt_refresh_lifespan: timedelta = constants.DEFAULT_JWT_REFRESH_LIFESPAN
    jwt_places: list[constants.JWTPlaces] = constants.DEFAULT_JWT_PLACES
    jwt_cookie_name: str = constants.DEFAULT_JWT_COOKIE_NAME
    jwt_header_name: str = constants.DEFAULT_JWT_HEADER_NAME
    jwt_header_type: str = constants.DEFAULT_JWT_HEADER_TYPE

    email_confirmation_uri: AnyHttpUrl
    email_confirmation_sender: EmailStr
    email_confirmation_subject: str = constants.DEFAULT_EMAIL_CONFIRMATION_SUBJECT
    email_confirmation_lifespan: timedelta = constants.DEFAULT_EMAIL_CONFIRMATION_LIFESPAN
    email_confirmation_template: str = _load_template("registration_email")
    email_reset_uri: AnyHttpUrl
    email_reset_sender: EmailStr
    email_reset_subject: str = constants.DEFAULT_EMAIL_CONFIRMATION_SUBJECT
    email_reset_lifespan: timedelta = constants.DEFAULT_EMAIL_CONFIRMATION_LIFESPAN
    email_reset_template: str = _load_template("reset_email")

    @model_validator(mode="after")
    def _validate_user_class(self) -> Self:
        """
        Validates the supplied user_class to make sure that it has the
        class methods and attributes necessary to function correctly.
        After validating class methods, will attempt to instantiate a dummy
        instance of the user class to test for the requisite attributes

        Requirements:

        - `lookup`:           method ->   Accepts a string parameter, returns instance
        - `identify`:         method ->   Accepts an identity parameter, returns instance
        - `identity`:         property -> Provides unique id for the instance
        - `rolenames`:        property -> Provides list of roles attached to instance
        - `hashed_password`:  property -> Provides hashed password for instance
        """
        require_condition(
            getattr(self.user_class, "lookup", None) is not None,
            dedent(
                """
                The user_class must have a lookup class method:
                `MyUserClass.lookup(name: str) -> MyUserClass`
                """
            ),
            raise_exc_class=ValueError,
        )
        require_condition(
            getattr(self.user_class, "identify", None) is not None,
            dedent(
                """
                The user_class must have an identify class method:
                user_class.identify(<identity>) -> <user instance>
                """
            ),
            raise_exc_class=ValueError,
        )

        dummy_user = None
        try:
            dummy_user = self.user_class()
            require_condition(
                hasattr(dummy_user, "identity"),
                dedent(
                    """
                    Instances of user_class must have an identity attribute:
                    user_instance.identity -> <unique id for instance>
                    """
                ),
                raise_exc_class=ValueError,
            )
            require_condition(
                self.roles_disabled or hasattr(dummy_user, "rolenames"),
                dedent(
                    """
                    Instances of user_class must have a rolenames attribute:
                    user_instance.rolenames -> [<role1>, <role2>, ...]
                    """
                ),
                raise_exc_class=ValueError,
            )
            require_condition(
                hasattr(dummy_user, "password"),
                dedent(
                    """
                    Instances of user_class must have a password attribute:
                    user_instance.password -> <hashed password>
                    """
                ),
                raise_exc_class=ValueError,
            )
        except Exception:
            logger.debug(
                unwrap(
                    """
                    Skipping instance validation because
                    user cannot be instantiated without arguments
                    """
                )
            )

        return self
