"""Alembic uses this to connect to the database and find the tables."""

from alembic import context

import depsentinel.tables  # noqa: F401  (registers the tables)
from depsentinel.db import Base, get_engine

with get_engine().connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()