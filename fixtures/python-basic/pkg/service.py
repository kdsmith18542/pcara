from .models import Team, User
import os


def load_team(name: str) -> Team:
    team = Team(name)
    team.add(User(name))
    return team


def env_name() -> str:
    return os.environ.get("TEAM_NAME", "default")
