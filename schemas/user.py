from pydantic import BaseModel, EmailStr

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "user"
    department: str = "General"
    clearance_level: int = 1

class UserResponse(BaseModel):
    id: int
    username: str
    email: EmailStr
    role: str
    department: str
    clearance_level: int
    two_fa_enabled: bool

    class Config:
        from_attributes = True
