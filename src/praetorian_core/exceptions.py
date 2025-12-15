from http import HTTPStatus
from buzz import Buzz


class PraetorianCoreException(Buzz):
    """Base exception for all Praetorian Core errors."""

    status_code: int = HTTPStatus.INTERNAL_SERVER_ERROR


class MissingClaimError(PraetorianCoreException):
    """
    The jwt token is missing a required claim
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class BlacklistedError(PraetorianCoreException):
    """
    The jwt token has been blacklisted and may not be used any more
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class ExpiredAccessError(PraetorianCoreException):
    """
    The jwt token has expired for access and must be refreshed
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class EarlyRefreshError(PraetorianCoreException):
    """
    The jwt token has not yet expired for access and may not be refreshed
    """

    status_code: int = HTTPStatus.TOO_EARLY  # 425


class ExpiredRefreshError(PraetorianCoreException):
    """
    The jwt token has expired for refresh. An entirely new token must be issued
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class MissingToken(PraetorianCoreException):
    """
    The header is missing the required jwt token
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class InvalidTokenHeader(PraetorianCoreException):
    """
    The token contained in the header is invalid
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class InvalidUserError(PraetorianCoreException):
    """
    The user is no longer valid and is now not authorized
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class MissingRoleError(PraetorianCoreException):
    """
    The token is missing a required role
    """

    status_code: int = HTTPStatus.FORBIDDEN


class MissingUserError(PraetorianCoreException):
    """
    The user could not be identified
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class AuthenticationError(PraetorianCoreException):
    """
    The entered user's password did not match the stored password
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class ClaimCollisionError(PraetorianCoreException):
    """
    Custom claims to pack into the JWT payload collide with reserved claims
    """


class LegacySchemeError(PraetorianCoreException):
    """
    The processed hash is using an outdated scheme
    """


class InvalidResetToken(PraetorianCoreException):
    """
    The supplied reset token is invalid
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class InvalidRegistrationToken(PraetorianCoreException):
    """
    The supplied registration token is invalid
    """

    status_code: int = HTTPStatus.UNAUTHORIZED


class MisusedRegistrationToken(PraetorianCoreException):
    """
    Attempted to use a registration token for normal access
    """

    status_code: int = HTTPStatus.FORBIDDEN


class MisusedResetToken(PraetorianCoreException):
    """
    Attempted to use a password reset token for normal access
    """

    status_code: int = HTTPStatus.FORBIDDEN


class ConfigurationError(PraetorianCoreException):
    """
    There was a problem with the configuration
    """
