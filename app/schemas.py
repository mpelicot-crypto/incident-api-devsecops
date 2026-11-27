from pydantic import BaseModel
from pydantic import BaseModel, ConfigDict

class UserCreate(BaseModel):
    username: str
    password: str
    role: str


class UserResponse(BaseModel):
    id: int
    username: str
    role: str

    class Config:
        from_attributes = True


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str
    description: str
    status: str
    severity: str
    


class IncidentResponse(BaseModel):
    id: int
    title: str
    description: str
    status: str
    severity: str
    owner_id: int

    class Config:
        from_attributes = True


class UserLogin(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str