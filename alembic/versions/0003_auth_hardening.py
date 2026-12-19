"""Add account lockout and session revocation fields."""
from alembic import op
import sqlalchemy as sa

revision = "0003_auth_hardening"
down_revision = "0002_workspace_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("app_users", sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("app_users", sa.Column("failed_login_count", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("app_users", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("app_users", "locked_until")
    op.drop_column("app_users", "failed_login_count")
    op.drop_column("app_users", "token_version")
