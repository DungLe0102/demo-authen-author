from pydantic import BaseModel, EmailStr

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "user"

class UserResponse(BaseModel):
    id: int
    username: str
    email: EmailStr
    role: str
    two_fa_enabled: bool

    class Config:
        from_attributes = True
