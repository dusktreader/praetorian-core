from datetime import timedelta
from typing import Any, Callable, Protocol, Self

from passlib.context import CryptContext
from snick import unwrap

from praetorian_core import constants
from praetorian_core.config import PraetorianCoreConfig
from praetorian_core.exceptions import ClaimCollisionError, LegacySchemeError, MissingUserError, PraetorianCoreException, AuthenticationError, InvalidUserError
from praetorian_core.protos import UserClassProto

class PraetorianCore:
    config: PraetorianCoreConfig
    password_context: CryptContext

    def __init__(self, config: PraetorianCoreConfig):
        self.config = config
        self.password_context = CryptContext(
            schemes=self.config.hash_allowed_schemes,
            default=self.config.hash_scheme,
            deprecated=self.config.hash_deprecated_schemes,
        )
        valid_schemes: tuple[str] = self.password_context.schemes()
        PraetorianCoreException.require_condition(
            self.config.hash_scheme in valid_schemes,
            f"hash_scheme must be one of the following schemes: {valid_schemes}",
        )

    def authenticate(self, username: str, password: str) -> UserClassProto:
        """
        Verify that a password matches the stored password for that username.

        If verification passes, return the matching user instance.

        Note:
            If `hash_autoupdate` is set in the config, then check our hash
            and update the user (if needed).  The developer is responsible
            for using the returned user object and updating the data storage
            endpoint.

            Otherwise, check if `hash_autotest` is set in the config. If it
            is, then check out hash and raise a `LegacySchemeError` if our hash
            is using the wrong scheme. Don't modify the user.
        """
        user = MissingUserError.enforce_defined(
            self.config.user_class.lookup(username),
            "The username and/or password are incorrect",
        )
        (verified, rehashed_password) = self.password_context.verify_and_update(
            password,
            user.hashed_password,
        )
        AuthenticationError.require_condition(
            verified,
            "The username and/or password are incorrect"
        )
        if rehashed_password:
            if self.config.hash_autoupdate:
                user.hashed_password = rehashed_password
            elif self.config.hash_autotest:
                used_hash = self.password_context.identify(user.hashed_password)
                raise LegacySchemeError(
                    unwrap(
                        f"""
                        User's password is hashed using the non-current scheme '{used_hash}'.
                        Use '{self.config.hash_scheme}' password hashing scheme instead.
                        """
                    )
                )
        return user

    def hash_password(self, raw_password: str) -> str:
        """
        Hash a plaintext password using the stored passlib password context.
        """
        return self.password_context.hash(raw_password)

    def _check_user(self, user: UserClassProto | None):
        """
        Check to make sure that a user is valid.

        First, check that the user is not None. If this check fails, raise a
        MissingUserError. Next, check if the user has a validation method.
        If the method does not exist, the check passes. If the method exists,
        call it. If the result of the call is not truthy, raise an InvalidUserError.
        """
        MissingUserError.enforce_defined(user, "Could not find the requested user")
        if user_validate_method := getattr(user, self.config.user_class_validation_method, None)
            InvalidUserError.require_condition(
                user_validate_method(),
                "The user is not valid or has had access revoked",
            )

    def encode_jwt_token(
        self,
        user: UserClassProto,
        override_access_lifespan: timedelta | None = None,
        override_refresh_lifespan: timedelta | None = None,
        bypass_user_check: bool = False,
        is_registration_token: bool = False,
        is_reset_token: bool = False,
        **custom_claims: Any,
    ) -> str:
        """
        Encode user data into a jwt token that can be used for authorization
        at protected endpoints.

        Args:
            override_access_lifespan:  Override's the instance's access
                                       lifespan to set a custom duration
                                       after which the new token's
                                       accessibility will expire. May not
                                       exceed the refresh_lifespan
            override_refresh_lifespan: Override's the instance's refresh
                                       lifespan to set a custom duration
                                       after which the new token's
                                       refreshability will expire.
            bypass_user_check:         Override checking the user for
                                       being real/active.  Used for
                                       registration token generation.
            is_registration_token:     Indicates that the token will be
                                       used only for email-based
                                       registration
            custom_claims:             Additional claims that should
                                       be packed in the payload. Note that
                                       any claims supplied here must be
                                       JSON compatible types
        """
        ClaimCollisionError.require_condition(
            set(custom_claims.keys()).isdisjoint(constants.RESERVED_CLAIMS),
            "The custom claims collide with required claims",
        )
        if not bypass_user_check:
            self._check_user(user)

        moment = pendulum.now("UTC")

        if override_refresh_lifespan is None:
            refresh_lifespan = self.refresh_lifespan
        elif isinstance(override_refresh_lifespan, dict):
            refresh_lifespan = pendulum.duration(**override_refresh_lifespan)
        else:
            refresh_lifespan = override_refresh_lifespan
        refresh_expiration = (moment + refresh_lifespan).int_timestamp

        if override_access_lifespan is None:
            access_lifespan = self.access_lifespan
        elif isinstance(override_access_lifespan, dict):
            access_lifespan = pendulum.duration(**override_access_lifespan)
        else:
            access_lifespan = override_access_lifespan
        access_expiration = min(
            (moment + access_lifespan).int_timestamp,
            refresh_expiration,
        )

        payload_parts = {
            "iat": moment.int_timestamp,
            "exp": access_expiration,
            "jti": str(uuid.uuid4()),
            "id": user.identity if is_jsonable(user.identity) else str(user.identity),
            "rls": ",".join(user.rolenames),
            REFRESH_EXPIRATION_CLAIM: refresh_expiration,
        }
        if is_registration_token:
            payload_parts[IS_REGISTRATION_TOKEN_CLAIM] = True
        if is_reset_token:
            payload_parts[IS_RESET_TOKEN_CLAIM] = True
        flask.current_app.logger.debug(
            "Attaching custom claims: {}".format(custom_claims),
        )
        payload_parts.update(custom_claims)

        if self.encode_jwt_token_hook:
            self.encode_jwt_token_hook(**payload_parts)
        return jwt.encode(
            payload_parts,
            self.encode_key,
            self.encode_algorithm,
        )
