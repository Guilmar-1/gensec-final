from datetime import datetime

from app.db.connection import get_db
from app.models.asset import Asset


class AssetRepository:
    """Simple CRUD helper for asset records."""

    def create(self, asset: Asset) -> int:
        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO assets (name, asset_type, environment, owner, notes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                asset.name,
                asset.asset_type,
                asset.environment,
                asset.owner,
                asset.notes,
                asset.created_at.isoformat(),
                asset.updated_at.isoformat(),
            ),
        )
        db.commit()
        return int(cursor.lastrowid)

    def list_all(self) -> list[Asset]:
        db = get_db()
        rows = db.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
        return [self._row_to_asset(row) for row in rows]

    def get_by_id(self, asset_id: int) -> Asset | None:
        db = get_db()
        row = db.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if row is None:
            return None
        return self._row_to_asset(row)

    def delete(self, asset_id: int) -> bool:
        db = get_db()
        cursor = db.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
        db.commit()
        return cursor.rowcount > 0

    def _row_to_asset(self, row) -> Asset:
        return Asset(
            id=row["id"],
            name=row["name"],
            asset_type=row["asset_type"],
            environment=row["environment"],
            owner=row["owner"],
            notes=row["notes"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )
