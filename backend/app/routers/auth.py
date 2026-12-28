from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.core.config import ADMIN_PASSWORD, ADMIN_USERNAME
from app.core.deps import get_current_user
from app.core.security import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

# Tek-admin hesabi: .env'deki ADMIN_PASSWORD her backend baslangicinda
# bir kez hashlenir, login istekleri bu hash'e karsi dogrulanir (duz
# metin karsilastirma yerine).
_ADMIN_PASSWORD_HASH = hash_password(ADMIN_PASSWORD)


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str


@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest):
    if body.username != ADMIN_USERNAME or not verify_password(body.password, _ADMIN_PASSWORD_HASH):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kullanici adi veya sifre hatali.",
        )
    token = create_access_token(ADMIN_USERNAME)
    return LoginResponse(access_token=token, username=ADMIN_USERNAME)


@router.get("/me")
def me(current_user: str = Depends(get_current_user)):
    return {"username": current_user}
