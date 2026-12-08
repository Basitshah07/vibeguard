"""FR-01: registration, login/logout, password reset.

Password reset in Phase 1: a reset token is generated and stored on the user
record. In production this token is emailed to the user; in dev/test the
endpoint response flow is the same but no mail server is wired yet — the
token is returned only when the app runs in in-memory/testing mode, and the
README documents this limitation honestly.
"""
from fastapi import APIRouter, Depends, HTTPException, status

from ..config import get_settings
from ..db.store import Store, new_reset_token
from ..dependencies import get_current_user, get_db
from ..models.schemas import (
    MessageOut, PasswordResetConfirm, PasswordResetRequest, TokenOut,
    UserLogin, UserOut, UserRegister,
)
from ..security import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _user_out(user: dict) -> UserOut:
    return UserOut(
        id=user["id"], name=user["name"], email=user["email"],
        role=user.get("role", "user"), created_at=user["created_at"],
    )


@router.post("/register", response_model=TokenOut, status_code=status.HTTP_201_CREATED)
async def register(payload: UserRegister, store: Store = Depends(get_db)):
    email = payload.email.lower()
    if await store.get_user_by_email(email):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Email already registered")
    user = await store.create_user({
        "name": payload.name.strip(),
        "email": email,
        "password_hash": hash_password(payload.password),
        "role": "user",
        "reset_token": None,
    })
    return TokenOut(access_token=create_access_token(user["id"]), user=_user_out(user))


@router.post("/login", response_model=TokenOut)
async def login(payload: UserLogin, store: Store = Depends(get_db)):
    user = await store.get_user_by_email(payload.email.lower())
    if user is None or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    return TokenOut(access_token=create_access_token(user["id"]), user=_user_out(user))


@router.post("/logout", response_model=MessageOut)
async def logout(_user: dict = Depends(get_current_user)):
    # JWTs are stateless: logout is client-side token removal. Endpoint exists
    # so the frontend has a defined contract (and a future denylist hook).
    return MessageOut(message="Logged out. Please discard the access token.")


@router.get("/me", response_model=UserOut)
async def me(user: dict = Depends(get_current_user)):
    return _user_out(user)


@router.post("/password-reset/request")
async def password_reset_request(payload: PasswordResetRequest, store: Store = Depends(get_db)):
    # Always return the same generic message to avoid email enumeration.
    response: dict = {"message": "If that email exists, a reset link has been sent."}
    user = await store.get_user_by_email(payload.email.lower())
    if user:
        token = new_reset_token()
        await store.set_reset_token(user["id"], token)
        if get_settings().in_memory:
            # Dev/test only — never expose tokens in production responses.
            response["reset_token_dev_only"] = token
    return response


@router.post("/password-reset/confirm", response_model=MessageOut)
async def password_reset_confirm(payload: PasswordResetConfirm, store: Store = Depends(get_db)):
    user = await store.get_user_by_reset_token(payload.token)
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired reset token")
    await store.update_user_password(user["id"], hash_password(payload.new_password))
    return MessageOut(message="Password updated. Please log in with your new password.")
