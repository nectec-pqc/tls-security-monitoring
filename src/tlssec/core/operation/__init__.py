import logging
_logger = logging.getLogger(__name__)

from datetime import datetime, timedelta, UTC
from pathlib import PurePosixPath

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tlssec.database.base import Base
import tlssec.core.model as m
import tlssec.core.cbom as cbom
import tlssec.core.opinion as opinion


def drop_database(
    engine: sa.Engine,
    *,
    entire_schema: bool = True,
):
    if entire_schema:
        _logger.info('dropping the entire database schema')
        with engine.begin() as connection:
            connection.execute(sa.text("DROP SCHEMA IF EXISTS public CASCADE"))
            connection.execute(sa.text("CREATE SCHEMA public"))
    else:
        _logger.info('dropping database objects managed by tlssec')
        Base.metadata.drop_all(engine)


def initialize_database(engine: Engine):
    _logger.info('initializing database')
    Base.metadata.create_all(engine)


def import_scan(
    scan: m.Scan | m.ScanTable,
    *,
    session: Session,
):
    if not isinstance(scan, m.ScanTable):
        scan = m.ScanTable(**scan.m_dump(exclude=['id']))
    session.add(scan)


def resolve_tag(
    session: Session, 
    path: PurePosixPath | str,
    create: bool = True,
) -> m.TagTable | None:
    """Get ORM object corresponding to tag path

    Parameters
    ----------
    create: bool
        Whether to create the tag and its parents if any didn't already exist.

    Returns
    -------
    The ORM object corresponding to tag path.
    Or return `None` if tag does not exist and `create = False`.
    """
    path = '/' / PurePosixPath(path)
    tags = path.parts[1:]
    if not tags:
        raise ValueError('Tag path can not be empty')
    parent_tag = None
    for tag in tags:
        existing = session.scalar(
            sa.select(m.TagTable)
            .where(m.TagTable.parent_id == (parent_tag.id if parent_tag else None))
            .where(m.TagTable.name == tag))
        if existing is None:
            if create:
                # Validate the segment name (charset/length) before persisting so
                # a malformed tag never lands in the database.
                m.Tag(name=tag)
                existing = m.TagTable(name=tag, parent=parent_tag)
                session.add(existing)
                session.flush()
            else:
                return None
        parent_tag = existing
    return parent_tag


def get_endpoints_by_tag(
    session: Session,
    tag_paths: list[str],
) -> list[m.EndpointTable]:
    """Return endpoints that have ALL of the given exact tags."""
    query = sa.select(m.EndpointTable)
    for tag_path in tag_paths:
        tag_row = resolve_tag(session, tag_path, False)
        if tag_row is None:
            return []
        query = query.where(
            m.EndpointTable.tags.any(m.TagTable.id == tag_row.id)
        )
    return list(session.scalars(query).all())


def endpoint_identity_key(endpoint) -> tuple:
    """Stable identity of an endpoint for de-duplication.

    The hostname is the stable identity of a monitored service; the IP is a
    per-scan observation that differs between tools and rotates behind a load
    balancer / round-robin DNS. So identity keys on the hostname when present,
    falling back to the IP only for IP-only endpoints.

    Known limitation: a PTR-derived hostname is trusted the same as a
    user-supplied one; distinguishing their origin is left to later work.
    """
    host = endpoint.hostname or (
        str(endpoint.ip) if endpoint.ip is not None else None
    )
    return (host, endpoint.port, endpoint.transport_protocol)


def find_new_endpoints(
    discovered: list[m.Endpoint],
    existing: list[m.EndpointTable],
) -> list[m.Endpoint]:
    """Return discovered endpoints not already tracked.

    Matches on ``(hostname-or-ip, port, transport)`` so a service whose IP
    rotates between discovery runs is not re-added as a new endpoint each time.
    """
    existing_keys = {endpoint_identity_key(ep) for ep in existing}
    return [
        ep for ep in discovered
        if endpoint_identity_key(ep) not in existing_keys
    ]


# TODO: add sorting
# TODO: add start from
# TODO: add limit
# TODO: add `required: true | false | None` filtering
def select_endpoints(
    session: Session,
    ids: list[int] = (),
    tag_paths: list[str] = (),
    ips: list[str] = (),
    hostnames: list[str] = (),
    port: int | None = None,
) -> list[m.EndpointTable]:
    """Select endpoints matching ALL of the given criteria (intersection).

    Each provided option adds a constraint the endpoint must satisfy:

    - `ids`, `ips`, `hostnames` match when the endpoint's value is one of the
      listed values (OR within a single option)
    - `tag_paths` requires the endpoint to carry ALL listed tags
    - `port` pins the port

    Because the options are ANDed together, combining e.g. `ips` + `hostnames` + `port`
    narrows down toward a single endpoint rather than widening the match.
    Disabled (retired) endpoints are included so they can be re-enabled.

    Raises ValueError if any explicitly requested id does not exist.
    """
    # TODO: Reduce roundtrip to database. Don't query per ID.
    missing = [
        endpoint_id
        for endpoint_id in ids
        if session.get(m.EndpointTable, endpoint_id) is None
    ]
    if missing:
        raise ValueError(f'no endpoint with id(s): {", ".join(map(str, missing))}')

    query = sa.select(m.EndpointTable)
    if ids:
        query = query.where(m.EndpointTable.id.in_(ids))
    if ips:
        query = query.where(m.EndpointTable.ip.in_(ips))
    if hostnames:
        query = query.where(m.EndpointTable.hostname.in_(hostnames))
    if port is not None:
        query = query.where(m.EndpointTable.port == port)
    for tag_path in tag_paths:
        tag_row = resolve_tag(session, tag_path, create = False)
        if tag_row is None:
            # A required tag does not exist, so nothing can match all criteria.
            return []
        query = query.where(m.EndpointTable.tags.any(m.TagTable.id == tag_row.id))

    return list(session.scalars(query).all())


def add_endpoint_tag(
    session: Session,
    endpoint: m.EndpointTable,
    path: PurePosixPath | str,
):
    """Attach each tag to `endpoint`

    - Idempotent
    - Parent tags along given path are also attached
    """
    # TODO: Should receive `m.Tag` instead of `PurePosixPath | str`
    leaf_tag = resolve_tag(session, path)
    for tag in leaf_tag.lineage:
        endpoint.tags.add(tag)


def remove_endpoint_tag(
    session: Session,
    endpoint: m.EndpointTable,
    path: PurePosixPath | str,
) -> bool:
    """Detach tag and its children tags from `endpoint`.

    Returns True if a tag was removed.
    """
    tag = resolve_tag(session, path, create = False)
    if tag is None:
        return False
    any_removal = False
    for existing_tag in tuple(endpoint.tags):
        if tag in existing_tag.lineage:
            endpoint.tags.remove(existing_tag)
            any_removal = True
    return any_removal


def set_endpoints_disabled(
    session: Session,
    endpoints: list[m.EndpointTable],
    disabled: bool,
):
    """Toggle scan participation for ``endpoints`` without touching their tags.

    Disabling stamps ``retire_at`` with the current time (recording when the
    endpoint was disabled). An already-disabled endpoint keeps its original
    timestamp so re-disabling never loses when it was first disabled. Enabling
    clears ``retire_at`` back to None. A non-empty ``retire_at`` therefore means
    "disabled", and empty means "active".
    """
    now = datetime.now(UTC)
    for endpoint in endpoints:
        if disabled:
            if endpoint.retire_at is None:
                endpoint.retire_at = now
        else:
            endpoint.retire_at = None


def endpoint_has_scans(session: Session, endpoint: m.EndpointTable) -> bool:
    """Return True if ``endpoint`` has any recorded scan history."""
    return session.scalar(
        sa.select(m.ScanTable.id)
        .where(m.ScanTable.belong_to_endpoint_id == endpoint.id)
        .limit(1)
    ) is not None


def delete_endpoints(session: Session, endpoints: list[m.EndpointTable]):
    """Hard-delete ``endpoints`` along with their tag associations.

    The tag rows themselves are left intact since they may be shared. Callers
    must not pass endpoints that carry scan history (see ``endpoint_has_scans``);
    those should be retired with ``set_endpoints_disabled`` instead so the
    history stays linked to them.
    """
    for endpoint in endpoints:
        session.delete(endpoint)


def find_endpoint_by_identity(
    session: Session,
    ip=None,
    hostname=None,
    port: int = 443,
    transport_protocol: str = 'tcp',
) -> m.EndpointTable | None:
    """Return the endpoint sharing this scan identity, or None.

    Identity is ``(hostname-or-ip, port, transport_protocol)`` -- the same key as
    ``endpoint_identity_key`` and the ``uq_endpoint_identity`` DB index. The host
    part prefers the hostname and falls back to the ip.
    """
    host = hostname if hostname else (str(ip) if ip is not None else None)
    if host is None:
        return None
    return session.scalar(
        sa.select(m.EndpointTable).where(
            sa.func.coalesce(m.EndpointTable.hostname, sa.func.host(m.EndpointTable.ip)) == host,
            m.EndpointTable.port == port,
            m.EndpointTable.transport_protocol == transport_protocol,
        )
    )


def make_endpoint(session, port, ip, hostname, tags=()):
    """Create the endpoint, or reuse the one with the same scan identity.

    Adding an endpoint that already exists is idempotent: the row is never
    duplicated (see ``find_endpoint_by_identity`` / ``uq_endpoint_identity``) and
    only ``tags`` not already present are attached.
    """
    endpoint = m.Endpoint(
        port = port,
        ip = ip,
        hostname = hostname,
    )
    endpoint_row = find_endpoint_by_identity(
        session,
        ip = endpoint.ip,
        hostname = endpoint.hostname,
        port = endpoint.port,
    )
    if endpoint_row is None:
        endpoint_row = m.EndpointTable(**endpoint.model_dump())
        session.add(endpoint_row)
        session.flush()
        _logger.info(f'adding endpoint {endpoint_row.hostname or endpoint_row.ip}:{endpoint_row.port}')
    else:
        _logger.info(f'endpoint {endpoint_row.hostname or endpoint_row.ip}:{endpoint_row.port} already exists; updating tags')

    for tag in tags:
        add_endpoint_tag(session, endpoint_row, tag)
    return endpoint_row


def is_in_cooldown(
    endpoint: m.EndpointTable,
    cooldown: timedelta,
    now: datetime,
) -> bool:
    """True if `endpoint` was scanned within the cooldown window.

    `endpoint.last_seen` must records the last time when endpoint was scanned successfully.
    Endpoint that has never been scanned has `last_seen` equals `None`.
    """
    if endpoint.last_seen is None:
        return False
    return endpoint.last_seen > now - cooldown


# --- CBOM / opinion layers -------------------------------------------------

def store_opinion_for_cbom(
    session: Session,
    cbom_row: m.CbomTable,
    scan_row: m.ScanTable,
) -> m.OpinionTable:
    """Derive and persist an opinion (Layer 3) for a stored CBOM."""
    record = opinion.derive(cbom_row, scan_row)
    opinion_row = m.OpinionTable(
        cbom_id=cbom_row.id,
        ruleset_version=record.ruleset_version,
        verdict=record.verdict,
    )
    session.add(opinion_row)
    session.flush()
    return opinion_row


def store_cbom_for_scan(
    session: Session,
    scan_row: m.ScanTable,
    *,
    with_opinion: bool = True,
    replace: bool = False,
) -> m.CbomTable:
    """Build and persist the CBOM (Layer 2) for a raw scan.

    With ``replace``, an existing CBOM for the scan is discarded first (its
    opinions cascade away), so a stale CBOM can be rebuilt in place. Passing an
    already-current scan without ``replace`` would violate the 1:1 constraint,
    so callers backfilling should use ``replace=True``.
    """
    if replace and scan_row.cbom is not None:
        session.delete(scan_row.cbom)
        session.flush()
    record = cbom.build(scan_row)
    cbom_row = m.CbomTable(
        scan_id = scan_row.id,
        builder_version = record.builder_version,
        document = record.document,
    )
    session.add(cbom_row)
    session.flush()
    if with_opinion:
        store_opinion_for_cbom(session, cbom_row, scan_row)
    return cbom_row


def scans_needing_cbom(session: Session) -> list[m.ScanTable]:
    """Raw scans with no CBOM, or a CBOM built by a different builder version."""
    return list(session.scalars(
        sa.select(m.ScanTable)
        .outerjoin(m.CbomTable, m.CbomTable.scan_id == m.ScanTable.id)
        .where(sa.or_(
            m.CbomTable.id.is_(None),
            # TODO: Use semver comparison. Higher version of cbom might not need replacing.
            m.CbomTable.builder_version != cbom.BUILDER_VERSION,
        ))
    ).all())


def cboms_needing_opinion(session: Session) -> list[m.CbomTable]:
    """CBOMs lacking an opinion at the current ruleset version."""
    current = sa.select(m.OpinionTable.cbom_id).where(
        m.OpinionTable.ruleset_version == opinion.RULESET_VERSION
    )
    return list(session.scalars(
        sa.select(m.CbomTable).where(m.CbomTable.id.not_in(current))
    ).all())


def backfill_cboms(session: Session, *, with_opinion: bool = True) -> int:
    """(Re)build CBOMs for every raw scan lacking a current one. Returns count."""
    scans = scans_needing_cbom(session)
    for scan_row in scans:
        store_cbom_for_scan(
            session,
            scan_row,
            with_opinion = with_opinion,
            replace = True,
        )
    return len(scans)


def backfill_opinions(session: Session) -> int:
    """Derive opinions for CBOMs lacking a current-ruleset opinion. Returns count."""
    cbom_rows = cboms_needing_opinion(session)
    for cbom_row in cbom_rows:
        store_opinion_for_cbom(session, cbom_row, cbom_row.scan)
    return len(cbom_rows)
