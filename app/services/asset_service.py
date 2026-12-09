from app.db.repository import AssetRepository
from app.models.asset import Asset


class AssetService:
    """Business logic layer for asset operations."""

    def __init__(self, repository: AssetRepository | None = None):
        self.repository = repository or AssetRepository()

    def register_asset(self, asset: Asset) -> int:
        """Store a new asset record."""
        return self.repository.create(asset)

    def get_assets(self) -> list[Asset]:
        """Return all asset records."""
        return self.repository.list_all()
