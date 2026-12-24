"""Database connection. Settings come from the .env file, never from the code."""

import os

from dotenv import load_dotenv
from sqlalchemy import URL, create_engine
from sqlalchemy.orm import DeclarativeBase

load_dotenv(".env")


class Base(DeclarativeBase):
    pass


def get_engine():
    password = os.getenv("DB_PASSWORD")
    if not password:
        raise RuntimeError("Add DB_PASSWORD to your .env file")
    url = URL.create(
        "postgresql+psycopg",
        username=os.getenv("DB_USER", "postgres"),
        password=password,  # special characters are handled safely
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "5432")),
        database=os.getenv("DB_NAME", "depsentinel"),
    )
    return create_engine(url)