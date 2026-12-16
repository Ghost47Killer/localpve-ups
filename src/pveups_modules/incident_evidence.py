def evidence_name(name):
    return isinstance(name,str) and bool(re.fullmatch(
        r"(?:manual-operation(?:-[0-9a-f]{32})?|automatic-operation-[0-9a-f]{32}|"
        r"incident-evidence-[0-9a-f]{32}|target-delivery-[0-9.]+|"
        r"target-evidence-[0-9.]+-[0-9a-f]{32})\.json",name))


def evidence_digest(name, record):
    if not evidence_name(name):
        fail("Invalid evidence filename.")
    return hashlib.sha256(json.dumps(dict(name=name,record=record),sort_keys=True,
                                    separators=(",",":"),allow_nan=False).encode()).hexdigest()


def evidence_receipt(directory, name, record):
    """Root-owned exact-content receipt; never rewrite historical outcomes."""
    identity=evidence_digest(name,record)
    path=Path(directory)/("incident-resolution-"+identity+".json")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1
                or stat.S_IMODE(st.st_mode)!=0o640):
            fail("Unsafe incident resolution receipt.")
        raw=stream.read(16385)
    if len(raw)>16384:
        fail("Oversized incident resolution receipt.")
    receipt=json.loads(raw)
    if (not isinstance(receipt,dict) or receipt.get("schema")!=1
            or receipt.get("digest")!=identity or receipt.get("file")!=name
            or receipt.get("disposition")!="independently_reviewed_no_pending_remote_jobs"
            or type(receipt.get("release")) is not bool
            or not isinstance(receipt.get("operator"),str) or not receipt["operator"]
            or not isinstance(receipt.get("reason"),str) or not receipt["reason"]):
        fail("Invalid incident resolution receipt.")
    return receipt


class LegacyEvidenceGeneration:
    """Process-local Linux filesystem generation for negative manual scans.

    No persisted negative result survives restart, restore or watch loss.
    The existing target leases exclude legitimate same-target manual writes;
    all current writers reserve durable target evidence before journal writes.
    Positive and automatic-latch evidence is never cached here.
    """
    def __init__(self):
        self.fd = None
        self.identity = None
        self.clean = set()

    def close(self):
        self.clean.clear()
        self.identity = None
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def ensure(self, directory):
        import ctypes
        st = directory.stat()
        identity = (str(directory), st.st_dev, st.st_ino)
        if self.fd is not None and self.identity == identity:
            return True
        self.close()
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            if fd < 0:
                return False
            self.fd = fd
            # modify, attrib, close_write, move/create/delete and self events.
            mask = 0x2 | 0x4 | 0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800
            if libc.inotify_add_watch(fd, os.fsencode(directory), mask) < 0:
                self.close()
                return False
            self.identity = identity
            return True
        except (OSError, AttributeError):
            self.close()
            return False

    def changed(self):
        """Invalidate on relevant changes, overflow, malformed events or loss."""
        import struct
        if self.fd is None:
            return True
        event = struct.Struct("iIII")
        dirty = False
        # Bound event processing; a continuously busy queue is not authority.
        for _ in range(32):
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                if dirty:
                    self.clean.clear()
                return dirty
            except OSError:
                self.close()
                return True
            pos = 0
            while pos < len(data):
                if len(data) - pos < event.size:
                    self.close()
                    return True
                _, mask, _, size = event.unpack_from(data, pos)
                pos += event.size
                if size > len(data) - pos:
                    self.close()
                    return True
                name = data[pos:pos+size].split(bytes(1), 1)[0]
                pos += size
                if mask & (0x400 | 0x800 | 0x2000 | 0x4000 | 0x8000):
                    self.close()
                    return True
                if name == b"manual-operation.json" or (name.startswith(b"manual-operation-") and name.endswith(b".json")):
                    dirty = True
        self.close()
        return True


_LEGACY_EVIDENCE_GENERATION = LegacyEvidenceGeneration()


def legacy_manual_candidates(addresses):
    """Reuse only a verified negative scan while its generation is unchanged."""
    addresses = set(addresses)
    generation = _LEGACY_EVIDENCE_GENERATION
    watched = generation.ensure(STATE)
    if watched:
        generation.changed()
    missing = addresses - generation.clean
    if not missing:
        return {address: [] for address in addresses}
    result = scan_legacy_manual_candidates(missing)
    if watched and generation.fd is not None and generation.changed():
        # A relevant writer changed history during the scan. Repeat without
        # trusting any negative result from the old generation.
        result = scan_legacy_manual_candidates(addresses)
        if generation.fd is not None and generation.changed():
            fail("Legacy manual evidence changed during reconciliation; retry after it is stable.")
    # Definite non-deliveries cannot seed a legacy latch. Treat a scan
    # containing only those outcomes as negative, without discarding any
    # accepted, uncertain, unknown or otherwise non-definite evidence.
    # Reuse is still guarded by the same filesystem generation and leases.
    result = {address: [item for item in entries
                        if item[2].get("state") not in COORDINATOR_DEFINITE]
              for address, entries in result.items()}
    if generation.fd is not None:
        if len(generation.clean) + len(result) > 64:
            generation.clean.clear()
        generation.clean.update(a for a, entries in result.items() if not entries)
    return {address: result.get(address, []) for address in addresses}


def scan_legacy_manual_candidates(addresses):
    """Fresh authoritative scan under target leases; keep conflicting evidence."""
    result = {address: [] for address in addresses}
    seen = {address: set() for address in addresses}
    latest = STATE / "manual-operation.json"
    for path in [latest, *sorted(STATE.glob("manual-operation-*.json"))]:
        if not os.path.lexists(path):
            continue
        record = operation_read(path)
        entries = record.get("nodes", {})
        for address in addresses.intersection(entries):
            entry = entries.get(address)
            if not isinstance(entry, dict):
                continue
            identity = record.get("id")
            operation_owner_path(identity)
            signature = (identity, entry.get("state"), entry.get("enrollment_id"))
            if signature not in seen[address]:
                result[address].append((identity, "manual", entry))
                seen[address].add(signature)
    return result


def legacy_target_evidence(config,node,manual_candidates=None):
    """Seed missing target state from legacy latches and latest manual journal.

    Never infer a safe non-send from missing or ambiguous legacy records.
    Old historical automatic receipts already past their recovery boundary are
    not automatically re-latched. An active reference without evidence is
    treated as uncertain, not silently discarded.
    """
    address=node["ip"]
    state=read_state()
    scopes=state.get("node_scopes",{})
    scope=scopes.get(address)
    ref=scope.get("sent") if isinstance(scope,dict) else state.get("sent")
    if not isinstance(scope,dict) and isinstance(ref,dict) and isinstance(ref.get("delivery"),dict) and address not in ref["delivery"]:
        ref=None
    candidates=[]
    if ref is not None:
        identity=ref.get("incident_id") if isinstance(ref,dict) else None
        if isinstance(identity,str) and re.fullmatch("[0-9a-f]{32}",identity):
            known=[r for r in [state.get("sent"),*state.get("incidents",[])]
                   if isinstance(r,dict) and r.get("incident_id")==identity]
            archived=STATE/("incident-evidence-"+identity+".json")
            if os.path.lexists(archived):
                known.append(operation_read(archived))
            for record in known:
                entry=record.get("delivery",{}).get(address)
                if isinstance(entry,dict):
                    candidates.append((identity,"automatic",entry))
            if not candidates:
                candidates.append((identity,"automatic",{}))
        else:
            # Deterministic synthetic identity preserves repeatable import.
            identity=hashlib.sha256(json.dumps([address,ref],sort_keys=True).encode()).hexdigest()[:32]
            candidates.append((identity,"automatic",{}))
    # A pre-coordinator manual history can contain more than the latest
    # operation. A missing current reservation is not proof it recovered.
    # Only import records for the exact target; keep conflicting evidence held.
    if manual_candidates is None:
        manual_candidates = legacy_manual_candidates({address})
    candidates.extend(manual_candidates.get(address, ()))
    # Prefer ambiguity over certainty when the sources disagree. Definite
    # non-send is left to existing authorization and bounded retry rules.
    held=[(identity,mode,entry) for identity,mode,entry in candidates
          if entry.get("state") not in COORDINATOR_DEFINITE]
    if not held:
        return None
    identity,mode,entry=held[-1]
    status="accepted" if all(e.get("state")=="accepted" for _,_,e in held) else "uncertain"
    enrollment=entry.get("enrollment_id")
    # Missing legacy identity cannot authorize recovery of a replaced host.
    if any(e.get("enrollment_id")!=enrollment for _,_,e in held):
        enrollment=None
    name=node.get("cluster","")
    return dict(schema=1,address=address,enrollment_id=enrollment,
                operation_id=identity,outage_id=identity,mode=mode,state=status,
                feeds=coordinator_feeds(config,node),recovery_seconds=config.get("recovery_seconds",0),
                coordinated=bool(name and cluster_mode(config,name)=="coordinated"),
                recovered=False,recovery=0,boot_id=coordinator_boot(),completed_at=runtime_wall(),
                completed_mono=runtime_monotonic(),legacy_import=True,
                legacy_sources=sorted({i for i,_,_ in held}))


def coordinator_import_legacy(config,node,manual_candidates=None):
    # Caller holds target lease. Never replace an existing coordinator record.
    if coordinator_read(node["ip"]) is not None:
        return
    record=legacy_target_evidence(config,node,manual_candidates)
    if record is not None:
        persist_json(STATE,record,coordinator_path(node["ip"]).name)


def coordinator_import_leased(config, nodes):
    missing = [n for n in nodes if coordinator_read(n["ip"]) is None]
    if not missing:
        return
    candidates = legacy_manual_candidates({n["ip"] for n in missing})
    for node in missing:
        coordinator_import_legacy(config, node, candidates)


def coordinator_import_missing(config):
    missing = [n for n in config.get("nodes", []) if coordinator_read(n["ip"]) is None]
    # Remote nodes share the controller lease; the local controller host
    # needs its existing exclusive lease. Never wait behind a busy target.
    for local in (False, True):
        members = [n for n in missing if bool(n.get("local")) == local]
        if not members:
            continue
        locks = acquire_targets(members)
        if locks is not None:
            try:
                coordinator_import_leased(config, members)
            finally:
                release_targets(locks)
            continue
        # Preserve independent progress if one member is contended.
        for node in members:
            locks = acquire_targets([node])
            if locks is None:
                continue
            try:
                coordinator_import_legacy(config, node)
            finally:
                release_targets(locks)
