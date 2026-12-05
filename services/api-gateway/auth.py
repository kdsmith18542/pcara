from datetime import datetime, timedelta
from jose import JWTError, jwt
from typing import Optional
import os
from dotenv import load_dotenv

load_dotenv()

_PLACEHOLDER_SECRETS = {
    "",
    "your-secret-key-here",
    "your_jwt_secret_here",
    "changeme",
    "change-me",
}
SECRET_KEY = os.getenv("JWT_SECRET", "").strip()
if SECRET_KEY in _PLACEHOLDER_SECRETS or len(SECRET_KEY) < 32:
    raise RuntimeError(
        "JWT_SECRET is unset, too short, or still a placeholder; refusing to "
        "start the v1 API with a weak signing key. Set JWT_SECRET to a strong "
        "random value (for example: openssl rand -hex 32)."
    )
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_token(token: str) -> Optional[int]:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            return None
        return int(user_id)
    except JWTError:
        return None