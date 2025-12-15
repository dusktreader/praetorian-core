from typing import Protocol, Self, Any


class UserClassProto(Protocol):

    @classmethod
    def lookup(cls: type[Self], name: str) -> Self | None:
        ...

    @classmethod
    def identify(cls: type[Self], name: str) -> Self:
        ...

    @property
    def identity(self) -> Any:
        ...

    @property
    def rolenames(self) -> list[str]:
        ...

    @property
    def hashed_password(self) -> str:
        ...

    @hashed_password.setter
    def hashed_password(self, value: str):
        ...
