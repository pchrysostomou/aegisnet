"""Asset use-cases against an in-memory store: conflicts, overlaps, seeding, updates."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from uuid import uuid4

import pytest

from aegisnet.domain.assets import (
    AssetNotFoundError,
    AssetPatch,
    AssetSpec,
    BulkTooLargeError,
    HostnameConflictError,
    NetworkOverlapError,
)
from aegisnet.domain.enums import AssetEnvironment
from aegisnet.domain.pagination import InvalidCursorError, encode_time_id
from aegisnet.domain.ports import AssetFilter
from aegisnet.services.asset_service import AssetService
from tests.fakes import FakeAssetStore

pytestmark = pytest.mark.unit

T0 = datetime(2026, 9, 1, tzinfo=UTC)


def _spec(hostname: str, *cidrs: str, **extra: object) -> AssetSpec:
    return AssetSpec.model_validate(
        {
            "hostname": hostname,
            "environment": "lab",
            "networks": [{"cidr": cidr, "is_primary": i == 0} for i, cidr in enumerate(cidrs)],
            **extra,
        }
    )


@pytest.fixture
def store() -> FakeAssetStore:
    return FakeAssetStore()


@pytest.fixture
def service(store: FakeAssetStore) -> AssetService:
    clock = iter(T0 + timedelta(minutes=i) for i in range(1000))
    return AssetService(store, clock=lambda: next(clock))


async def test_create_stores_networks_and_stamps_the_clock(service: AssetService) -> None:
    record = await service.create(_spec("ws-10.example.test", "10.10.0.10/32"))
    assert record.hostname == "ws-10.example.test"
    assert [str(n.cidr) for n in record.networks] == ["10.10.0.10/32"]
    assert record.networks[0].is_primary is True
    assert record.created_at == T0


async def test_duplicate_hostname_is_refused(service: AssetService) -> None:
    await service.create(_spec("dup.example.test"))
    with pytest.raises(HostnameConflictError):
        await service.create(_spec("DUP.example.test"))


async def test_cross_asset_overlap_is_refused_and_named(service: AssetService) -> None:
    await service.create(_spec("a.example.test", "10.10.0.0/24"))
    with pytest.raises(NetworkOverlapError) as excinfo:
        await service.create(_spec("b.example.test", "10.10.0.11/32"))
    assert "10.10.0.11/32 overlaps 10.10.0.0/24" in str(excinfo.value)
    assert excinfo.value.overlaps[0].other_cidr == ip_network("10.10.0.0/24")


async def test_an_asset_may_hold_nested_networks_of_its_own(service: AssetService) -> None:
    record = await service.create(_spec("site.example.test", "10.20.0.0/24", "10.20.0.7/32"))
    resolved = await service.resolve(ip_address("10.20.0.7"))
    assert resolved is not None
    assert resolved.asset.id == record.id and str(resolved.matched_cidr) == "10.20.0.7/32"


async def test_update_replaces_networks_and_ignores_its_own_old_ones(
    service: AssetService, store: FakeAssetStore
) -> None:
    record = await service.create(_spec("x.example.test", "10.30.0.0/24"))
    patch = AssetPatch.model_validate(
        {"criticality": 5, "networks": [{"cidr": "10.30.0.0/25", "is_primary": True}]}
    )
    updated = await service.update(record.id, patch)
    assert updated.criticality == 5
    assert [str(n.cidr) for n in updated.networks] == ["10.30.0.0/25"]
    assert updated.updated_at > record.updated_at
    other = await service.create(_spec("y.example.test", "10.30.0.128/25"))
    with pytest.raises(NetworkOverlapError):
        await service.update(
            other.id, AssetPatch.model_validate({"networks": [{"cidr": "10.30.0.0/25"}]})
        )


async def test_update_rejects_a_taken_hostname_but_allows_keeping_ones_own(
    service: AssetService,
) -> None:
    first = await service.create(_spec("one.example.test"))
    await service.create(_spec("two.example.test"))
    await service.update(first.id, AssetPatch.model_validate({"hostname": "one.example.test"}))
    with pytest.raises(HostnameConflictError):
        await service.update(first.id, AssetPatch.model_validate({"hostname": "two.example.test"}))


async def test_deactivate_hides_from_resolution_and_frees_its_networks(
    service: AssetService,
) -> None:
    record = await service.create(_spec("gone.example.test", "10.40.0.0/24"))
    deactivated = await service.deactivate(record.id)
    assert deactivated.is_active is False
    assert await service.resolve(ip_address("10.40.0.1")) is None
    await service.create(_spec("new.example.test", "10.40.0.0/24"))  # no overlap with inactive


async def test_a_machine_that_comes_back_does_not_take_its_address_from_another_one(
    service: AssetService,
) -> None:
    """It kept the address on file when it was retired. With two owners the older one is asked
    for, which is the wrong one."""
    old = await service.create(_spec("old.example.test", "10.40.0.7/32"))
    await service.deactivate(old.id)
    assert (await service.update(old.id, AssetPatch(is_active=True))).is_active
    await service.deactivate(old.id)
    await service.create(_spec("new.example.test", "10.40.0.7/32"))

    with pytest.raises(NetworkOverlapError, match=r"10\.40\.0\.7/32 overlaps 10\.40\.0\.7/32"):
        await service.update(old.id, AssetPatch(is_active=True))
    assert not (await service.update(old.id, AssetPatch(criticality=1))).is_active
    elsewhere = AssetPatch.model_validate(
        {"is_active": True, "networks": [{"cidr": "10.40.0.8/32"}]}
    )
    assert (await service.update(old.id, elsewhere)).is_active


async def test_unknown_assets_raise(service: AssetService) -> None:
    with pytest.raises(AssetNotFoundError):
        await service.get(uuid4())
    with pytest.raises(AssetNotFoundError):
        await service.update(uuid4(), AssetPatch(criticality=1))
    with pytest.raises(AssetNotFoundError):
        await service.deactivate(uuid4())


async def test_bulk_create_checks_everything_before_writing(
    service: AssetService, store: FakeAssetStore
) -> None:
    await service.create(_spec("taken.example.test", "10.50.0.0/24"))
    with pytest.raises(HostnameConflictError, match="duplicate hostname in request"):
        await service.bulk_create([_spec("d.example.test"), _spec("d.example.test")])
    with pytest.raises(NetworkOverlapError):
        await service.bulk_create(
            [_spec("m.example.test", "10.60.0.0/24"), _spec("n.example.test", "10.60.0.9/32")]
        )
    with pytest.raises(NetworkOverlapError):
        await service.bulk_create([_spec("o.example.test", "10.50.0.1/32")])
    with pytest.raises(HostnameConflictError, match="already exists"):
        await service.bulk_create([_spec("taken.example.test")])
    with pytest.raises(BulkTooLargeError):
        await service.bulk_create([_spec(f"h{i}.example.test") for i in range(501)])
    assert store.create_many_calls == 0
    created = await service.bulk_create(
        [_spec("p.example.test", "10.70.0.0/24"), _spec("q.example.test")]
    )
    assert len(created) == 2 and store.create_many_calls == 1


async def test_seed_creates_then_updates_by_hostname(
    service: AssetService, store: FakeAssetStore
) -> None:
    specs = [
        _spec("a.example.test", "10.80.0.1/32", criticality=2),
        _spec("b.example.test", "10.80.0.2/32"),
    ]
    first = await service.seed(specs)
    assert (first.created, first.updated) == (2, 0)
    again = await service.seed(
        [_spec("a.example.test", "10.80.0.9/32", criticality=5), _spec("c.example.test")]
    )
    assert (again.created, again.updated) == (1, 1)
    a = await service.get((await store.get_by_hostname("a.example.test")).id)  # type: ignore[union-attr]
    assert a.criticality == 5 and [str(n.cidr) for n in a.networks] == ["10.80.0.9/32"]
    assert len(store.rows) == 3
    with pytest.raises(HostnameConflictError, match="needs a hostname"):
        await service.seed([AssetSpec.model_validate({"environment": "lab"})])


async def _inventory(service: AssetService) -> dict[str | None, list[str]]:
    page = await service.list(AssetFilter(limit=50))
    return {record.hostname: [str(n.cidr) for n in record.networks] for record in page.items}


async def test_a_file_that_changed_is_seeded_again(service: AssetService) -> None:
    """The guide says to do that after every change (docs/live-sensor.md). A machine that got
    another name and two that swapped their addresses used to end in an overlap."""
    await service.seed([_spec("laptop", "192.168.1.23/32"), _spec("phone", "192.168.1.24/32")])

    swapped = [_spec("laptop", "192.168.1.24/32"), _spec("phone", "192.168.1.23/32")]
    assert (await service.seed(swapped)).retired == ()
    assert await _inventory(service) == {
        "laptop": ["192.168.1.24/32"],
        "phone": ["192.168.1.23/32"],
    }

    renamed = [_spec("laptop", "192.168.1.24/32"), _spec("tablet", "192.168.1.23/32")]
    outcome = await service.seed(renamed)
    assert (outcome.created, outcome.updated, outcome.retired) == (1, 1, ("phone",))
    resolved = await service.resolve(ip_address("192.168.1.23"))
    assert resolved is not None and resolved.asset.hostname == "tablet"

    # The old name comes back, and one that is left out stays what it was.
    assert (await service.seed([_spec("phone", "192.168.1.23/32")])).retired == ("tablet",)
    assert await _inventory(service) == {
        "laptop": ["192.168.1.24/32"],
        "phone": ["192.168.1.23/32"],
    }


async def test_a_file_can_name_more_machines_than_a_request(service: AssetService) -> None:
    machines = [_spec(f"pc-{n}", f"10.90.{n // 250}.{n % 250}/32") for n in range(501)]
    assert (await service.seed(machines)).created == 501
    assert (await service.seed(machines)).updated == 501


async def test_a_machine_that_the_file_does_not_name_loses_only_what_the_file_gives_away(
    service: AssetService,
) -> None:
    server = await service.create(_spec("server", "192.168.1.9/32", "192.168.1.10/32"))
    assert (await service.seed([_spec("printer", "192.168.1.10/32")])).retired == ()
    assert await _inventory(service) == {
        "server": ["192.168.1.9/32"],
        "printer": ["192.168.1.10/32"],
    }
    assert (await service.get(server.id)).networks[0].is_primary


async def test_a_file_that_contradicts_the_inventory_or_itself_changes_nothing(
    service: AssetService,
) -> None:
    await service.create(_spec("site", "192.168.1.0/24"))
    await service.create(_spec("laptop", "10.0.0.23/32"))
    before = await _inventory(service)
    moved = _spec("laptop", "10.0.0.24/32")
    with pytest.raises(NetworkOverlapError, match=r"192\.168\.1\.9/32 overlaps 192\.168\.1\.0/24"):
        await service.seed([moved, _spec("phone", "192.168.1.9/32")])
    with pytest.raises(NetworkOverlapError):
        await service.seed([moved, _spec("phone", "10.0.0.24/32")])
    with pytest.raises(HostnameConflictError, match="duplicate hostname"):
        await service.seed([moved, moved])
    assert await _inventory(service) == before


async def test_list_validates_limit_and_cursor(service: AssetService) -> None:
    with pytest.raises(ValueError, match="between 1 and"):
        await service.list(AssetFilter(limit=201))
    with pytest.raises(InvalidCursorError):
        await service.list(AssetFilter(cursor="junk"))
    page = await service.list(AssetFilter(cursor=encode_time_id(T0, uuid4())))
    assert page.items == ()


def test_environment_round_trip_on_records() -> None:
    assert _spec("z.example.test", environment="staging").environment is AssetEnvironment.staging
