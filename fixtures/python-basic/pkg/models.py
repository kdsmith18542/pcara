"""Domain models used by the Python fixture."""

DEFAULT_ROLE = "member"


class User:
    def __init__(self, name: str):
        self.name = name

    def display(self) -> str:
        return self.name


class Team:
    members: list[User]

    def __init__(self, name: str):
        self.name = name
        self.members = []

    def add(self, user: User) -> None:
        self.members.append(user)
