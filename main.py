from fastapi import FastAPI
from database import engine, Base
from routes.auth import router as auth_router
from routes.users import router as users_router

# Tạo bảng trong DB
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Basic Auth (1FA & 2FA OTP) + RBAC")

app.include_router(auth_router)
app.include_router(users_router)
