"""The routed multicast learner's decision logic and its locking discipline.

Two halves. The first compiles the contract -- every refusal, the oif walk and
what the FIB chain does to the group list -- against stubs, because a rig only
ever shows the one shape a routing daemon happens to write. The second reads
the source: the three ordering rules this learner lives under cannot be
observed from a passing test, only from code that never breaks them.
"""

from ask_orch import kernel_line
from ask_orch.process import run_process

from _host_mroute_learner import (
    ROOT,
    _assert_not_inside,
    _between,
    _held_regions,
    _hunk_in,
    _hunks,
    _ordered,
    mr_structs,
)

import os
from pathlib import Path
import re

from _host_pppoe_hm import (declaration)
from _host_flowtable import (flowtable_source)
from _host_qos_lifecycle import (function)
from _kernel_source import (kernel_source)


def test_mroute_learner(tmp_path):
    source = flowtable_source()
    # The real state, not a restatement: a field added or resized on any of
    # these has to fail here rather than compile into a harness that no longer
    # matches what the adapter keeps.
    enum_start = source.index("enum ft_mr_state {")
    header = (ROOT / "cdx/cdx_mcast_backend.h").read_text()
    (tmp_path / "mroute_learner.inc").write_text(
        re.search(r"^#define FT_MR_OIF_TEXT\b.*\n", source, re.M).group(0)
        + re.search(r"^#define FT_MR_MAX_GROUPS\b.*\n", source, re.M).group(0)
        + declaration(header, "cdx_mc_listener")
        + declaration(header, "cdx_mc_group_spec")
        + source[enum_start:source.index("};", enum_start) + 3]
        + mr_structs(source)
        # The table the decision reads, declared between the struct it is an
        # array of and the functions that read it. The production definition
        # sits with the rest of the learner's state, which this harness owns.
        + "static struct ft_mr_vif ft_mr_vif[2][MAXVIFS];\n"
        + "\n".join(function(source, name) for name in [
            # Shared with the unicast path, and the routed oif walk is its
            # second caller -- so it is compiled here rather than stubbed.
            "ft_vlan_lower",
            "ft_bridge_vlan",
            # Both learners' MTU bound, shared with the bridged one, and
            # what a port's MAC delivers, shared with the unicast bound.
            "ft_mc_link_mtu",
            "ft_port_arriving",
            "ft_mr_idx",
            "ft_mr_default_table",
            "ft_mr_state_text",
            "ft_mr_refusal",
            "ft_mr_specific",
            "ft_mr_scope_ok",
            "ft_mr_host_member",
            "ft_mr_ingress_port",
            "ft_mr_ingress_bridge",
            "ft_mr_listener",
            "ft_mr_bridge_vid",
            "ft_mr_expand_bridge",
            "ft_mr_expand",
            "ft_mr_plan_put",
            "ft_mr_vif_dev",
            "ft_mr_vrf_dev",
            "ft_mr_xfrm_plain",
            "ft_mr_derive",
            "ft_mr_plan_same",
            # The index the chain's events look their group up in.
            "ft_mr_key",
            "ft_mr_find",
            "ft_mr_link",
            "ft_mr_dirty_family",
            "ft_mr_apply",
            # What the chain and a resync's dump are turned into, or not.
            "ft_mr_event_alloc",
        ]))
    binary = tmp_path / "mroute_learner"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("mroute_learner.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })


def test_the_fib_handler_only_queues():
    """The FIB chain is an atomic notifier chain and every mr_* caller asserts
    RTNL, so the handler runs in process context under RTNL and may not sleep
    or wait for the transaction. It holds what the worker will need, appends
    to a queue under a spinlock, and returns.
    """
    source = flowtable_source()
    body = function(source, "ft_mr_fib_event") + function(source, "ft_mr_event_alloc")
    for forbidden in ("cdx_ft_begin", "mutex_lock", "rtnl_lock",
                      "GFP_KERNEL", "cdx_mc_group_add", "cdx_mc_group_del",
                      "cdx_mc_group_replace", "cdx_mc_port_supported"):
        assert forbidden not in body, (
            f"{forbidden} cannot be reached from an atomic chain holding RTNL")
    assert "GFP_ATOMIC" in body, "the only allocation flag available here"
    assert "queue_work(cdx_ctl_wq, &ft_mr_work)" in body, "the worker does the rest"
    # And it holds what it queues, because by the time the worker runs the
    # entry may be deleted and the device unregistered.
    assert "mr_cache_hold" in body
    assert "dev_hold" in body


def test_the_worker_never_holds_a_lock_across_the_transaction():
    """/proc takes cdx_ft_begin() and then ft_mr_lock, so a worker that took
    the transaction while holding the lock would close a cycle with it. And
    cdx_ctrl_lock_with_rtnl() states the other one outright: never wait for
    RTNL or the control mutex while holding the other. The worker waits for
    RTNL, so it never holds the transaction then; the one caller that takes
    the transaction under RTNL is the drain, below.
    """
    body = function(flowtable_source(), "ft_mr_work_fn")
    assert "cdx_ft_begin();" in body, "the worker is where the hardware happens"
    for lock, unlock, why in (
        ("mutex_lock(&ft_mr_lock)", "mutex_unlock(&ft_mr_lock)",
         "ft_mr_lock must be released before the transaction is taken"),
        ("rtnl_lock()", "rtnl_unlock()",
         "RTNL must be released before the transaction is taken"),
    ):
        _assert_not_inside(body, _held_regions(body, lock, unlock),
                           "cdx_ft_begin()", why)


def test_the_worker_decides_against_the_chain_as_it_stands():
    """After registration the chain's producers all run under RTNL, so what
    the queue holds under the RTNL a derivation runs under stays as found; one
    found holding something that could change the answer was written while
    the worker waited, and is applied first. The look has to sit between
    taking RTNL and deriving, and handing the group back must follow the lock
    order: RTNL let go of before the learner lock, and no transaction at all.
    """
    source = flowtable_source()
    assert "ASSERT_RTNL();" in function(source, "ft_mr_queue_behind")
    worker = function(source, "ft_mr_work_fn")
    lock = worker.index("rtnl_lock();")
    look = worker.index("ft_mr_queue_behind(target, unresolved)")
    derive = worker.index("ft_mr_derive(target, &plan)")
    assert lock < look < derive
    back = worker[look:worker.index("goto again;", look)]
    assert "cdx_ft_begin" not in back
    assert back.index("rtnl_unlock();") < back.index("mutex_lock(&ft_mr_lock);")
    assert "FT_MR_MAX_RESTARTS" in worker[lock:look], \
        "a chain that never falls quiet must not keep every group waiting"
    # The hand-back's own rtnl_unlock() ends the region the lock-order model
    # above computes, so the rest of the decision is checked here: nothing
    # between the look and the unlock that follows the derivation takes the
    # transaction.
    decided = worker.index("rtnl_unlock();", derive)
    assert "cdx_ft_begin" not in worker[look:decided]
    # And a resync this run could not finish is not asked for per wait. Which
    # one that was is the resync's own answer, decided under the RTNL it held,
    # not the pending bits read after it let go -- an event lost in between
    # would read as one it had tried.
    assert worker.index("unresolved = ft_mr_resync();") < lock
    assert "unresolved = READ_ONCE" not in worker
    resync = function(source, "ft_mr_resync")
    assert resync.index("failed |= BIT(idx);") < resync.index("rtnl_unlock();")


def test_a_resync_replays_against_the_index_under_its_rtnl():
    """A resync replays every entry the kernel has, and each finds its group
    in the index by the entry it follows, keyed under the adapter's per-boot
    seed as its other indexes are. What the queue held from before the
    snapshot is dropped under the RTNL the snapshot was taken under: let go
    of first, an older event queued behind it would undo it (A467)."""
    source = flowtable_source()
    assert "ft_hash_seed" in function(source, "ft_mr_key")
    assert "hash_for_each_possible(ft_mr_index" in function(source, "ft_mr_find")
    resync = function(source, "ft_mr_resync")
    regions = _held_regions(resync, "rtnl_lock();", "rtnl_unlock();")
    stale = resync.index("list_move_tail(&ev->list, &stale);")
    assert any(start < stale < end for start, end in regions)
    assert resync.index("ops->fib_dump(") < stale


def test_the_drain_takes_no_rtnl_of_its_own():
    """The drain takes the transaction itself -- under the RTNL a tc command
    holds, or with none, from CDX's release of a torn-down tree's channels --
    the order the bind path already takes; it takes no RTNL of its own, never
    waits for the worker, and takes ft_mr_lock only inside the transaction. The worker, for its part, keeps the group's
    hardware until it is inside its own transaction and records before it
    leaves, so the drain never meets a group it cannot rebuild -- a group
    going over to a bridge's copies included, whose entry of its own is
    recorded gone before the transaction is let go.
    """
    source = flowtable_source()
    drain = function(source, "ft_mr_egress_drain")
    for forbidden in ("rtnl_lock()", "flush_work", "cancel_work", "busy"):
        assert forbidden not in drain, forbidden
    assert drain.index("cdx_ft_begin();") < drain.index("mutex_lock(&ft_mr_lock)")
    assert drain.index("mutex_unlock(&ft_mr_lock)") < drain.index("cdx_ft_end();")
    # The installed spec, whole, as it was built: never one made up here
    # from the group's fields, which would leave the ingress tags out.
    assert "cdx_mc_group_replace(g->hw, &g->hw_spec)" in drain
    assert "memset(&spec" not in drain
    worker = function(source, "ft_mr_work_fn")
    taken = worker.index("hw = target->hw;")
    begin = worker.rindex("cdx_ft_begin();", 0, taken)
    end = worker.index("cdx_ft_end();", taken)
    assert begin < taken < worker.index("ft_mr_record(", taken) < end
    assert "cdx_ft_end();" not in worker[begin:taken]
    # Every place the worker takes the entry away from the group is inside
    # that transaction.
    at = worker.find("target->hw = NULL")
    while at != -1:
        assert begin < at < end, "the group's hardware stays the group's until the transaction"
        at = worker.find("target->hw = NULL", at + 1)
    record = function(source, "ft_mr_record")
    assert "g->hw_spec = plan->spec;" in record
    # The recorded spec borrows the listeners, so it goes with them: with the
    # copies half, which releasing the whole set releases too.
    assert "memset(&g->hw_spec, 0, sizeof(g->hw_spec));" in function(source, "ft_mr_release_copies")
    assert "ft_mr_release_copies(g);" in function(source, "ft_mr_release_set")


def test_the_two_learners_never_nest_their_locks():
    """One order, everywhere. The routed worker reads the kernel snapshot
    with ft_mr_lock released; the bridged side never reaches into the routed
    learner at all, it only kicks the worker.
    Nesting them in both directions is the deadlock this rules out.
    """
    source = flowtable_source()
    regions = _held_regions(source, "mutex_lock(&ft_mc_lock)",
                            "mutex_unlock(&ft_mc_lock)")
    _assert_not_inside(source, regions, "mutex_lock(&ft_mr_lock)",
                       "ft_mr_lock must never be taken under ft_mc_lock")
    regions = _held_regions(source, "mutex_lock(&ft_mr_lock)",
                            "mutex_unlock(&ft_mr_lock)")
    _assert_not_inside(source, regions, "mutex_lock(&ft_mc_lock)",
                       "ft_mc_lock must never be taken under ft_mr_lock")
    # The one call into the bridged learner made inside this worker's
    # transaction asks for a discard's group id, with ft_mr_lock and RTNL both
    # released: the transaction then ft_mc_lock, /proc's order.
    worker = re.sub(r"/\*.*?\*/", "", function(source, "ft_mr_work_fn"), flags=re.S)
    for lock, unlock in (("mutex_lock(&ft_mr_lock)", "mutex_unlock(&ft_mr_lock)"),
                         ("rtnl_lock()", "rtnl_unlock()")):
        _assert_not_inside(worker, _held_regions(worker, lock, unlock),
                           "ft_mc_evict_discard(", f"{lock} is held across the eviction")
    asked = worker.index("ft_mc_evict_discard(")
    begin = worker.rindex("cdx_ft_begin();", 0, asked)
    assert "cdx_ft_end();" not in worker[begin:asked]
    # The bridged handler's only coupling to this learner.
    swdev = function(source, "ft_mc_swdev_obj")
    assert "ft_mr_kick()" in swdev, (
        "a membership change has to re-derive the routed groups that expand "
        "through that bridge")
    assert "ft_mr_lock" not in swdev


def test_the_derivation_touches_no_hardware_and_takes_no_rtnl():
    """It already holds RTNL, so taking it again would deadlock, and the
    transaction may not be taken under it at all. Everything it reads is
    netdev and bridge state.
    """
    body = function(flowtable_source(), "ft_mr_derive")
    for forbidden in ("cdx_ft_begin", "rtnl_lock()", "ft_mr_offload_flag",
                      "mutex_lock(&ft_mr_lock)", "cdx_mc_group_add",
                      "cdx_mc_group_replace", "cdx_mc_group_del"):
        assert forbidden not in body, f"{forbidden} does not belong here"
    assert "ASSERT_RTNL();" in body, "the walk needs RTNL and should say so"


def test_the_mtu_bound_is_rechecked_without_an_mfc_event():
    """Neither a device MTU change nor the IPv6 MTU sysctl touches the MFC, so
    the bound a group was admitted under would otherwise hold for its life.
    The device change kicks the worker; a listener's IPv6 MTU sysctl, which no
    event reports, is found by the periodic refresh re-deriving every group,
    installed ones included.
    """
    source = flowtable_source()
    derive = function(source, "ft_mr_derive")
    assert "return FT_MR_REFUSED_MTU;" in derive
    # What arrives is the parent's port's to say, not the parent's (A346).
    assert "out_mtu < ft_port_arriving(spec.in)" in derive
    assert "ft_mc_link_mtu(vif_dev" not in derive
    # After the listeners, because only they say how narrow the copies are.
    assert derive.index("FT_MR_REFUSED_MTU") > derive.rindex("FT_MR_REFUSED_LISTENER")
    refresh = function(source, "ft_mr_stats_fn")
    assert "g->dirty = true;" in refresh
    link = function(source, "ft_mc_link_mtu")
    assert "idev->cnf.mtu6" in link, "an IPv6 copy is bounded in its own units"


# ------------------------------------------------------------- references

def test_every_reference_the_learner_takes_is_released():
    """A group pins its ingress port and every listener for as long as the
    hardware entry names them -- the backend borrows exactly those pointers --
    and it holds the kernel's own cache entry for as long as it is keyed on
    it. One path releases all of them.
    """
    source = flowtable_source()
    free = function(source, "ft_mr_group_free")
    assert "ft_mr_release_set(g)" in free
    assert "mr_cache_put(g->mfc)" in free
    release = function(source, "ft_mr_release_set")
    # The listeners through the copies half, which a listener's own device
    # going releases on its own; the ingress here.
    assert "ft_mr_release_copies(g);" in release
    assert "dev_put(g->listener[i].dev)" in function(source, "ft_mr_release_copies")
    assert "dev_put(g->in)" in release

    # mr_cache_put() can free the entry through RCU, so a flag written after
    # it is written into freed memory.
    assert free.index("ft_mr_offload_flag(g, false)") < \
        free.index("mr_cache_put(g->mfc)"), (
        "MFC_OFFLOAD must be cleared before the reference goes")

    # And nothing else frees a group, so there is one place to get it right.
    others = [n for n in ("ft_mr_apply", "ft_mr_work_fn", "ft_mr_exit")
              if "kfree(g)" in function(source, n)]
    assert not others, f"groups must be freed only by ft_mr_group_free: {others}"


def test_a_plan_is_adopted_whole_or_returned_whole():
    """The backend borrows the plan's device pointers, so a group that owned
    some of them would name one it did not. Either the group takes the lot or
    ft_mr_plan_put() gives the lot back.
    """
    source = flowtable_source()
    put = function(source, "ft_mr_plan_put")
    assert "dev_put(plan->spec.listener[i].dev)" in put
    assert "dev_put(plan->spec.in)" in put
    assert "memset(plan, 0, sizeof(*plan))" in put, (
        "a returned plan must not be returned twice")
    worker = function(source, "ft_mr_work_fn")
    assert "ft_mr_plan_put(&plan);" in worker
    # The worker records through ft_mr_record(), which adopts the plan.
    assert worker.count("ft_mr_record(") == 2
    record = function(source, "ft_mr_record")
    assert "memset(plan, 0, sizeof(*plan));" in record, (
        "an adopted plan must be emptied before the unconditional put")


def test_the_learner_lets_go_of_a_device_that_went_away():
    """ipmr removes a VIF when its device unregisters, but not when the link
    merely goes down, and a reference still held when netdev_wait_allrefs()
    starts spinning is a device that never finishes unregistering.
    """
    source = flowtable_source()
    netdev = function(source, "ft_netdev_event")
    assert netdev.count("ft_mr_device_gone(dev)") == 2, (
        "both the link going down and unregistration must reach the learner")
    gone = function(source, "ft_mr_device_gone")
    assert "ft_mr_release_set(g)" in gone, "released here, not by the worker"
    # A listener's device only its copies: the ingress is still the key the
    # entry is swapped under.
    assert "ft_mr_release_copies(g)" in gone
    assert "g->in == dev" in gone, "as an ingress"
    assert "g->listener[i].dev == dev" in gone, "as a listener"
    # A port coming back has nothing else that would reconsider a group: the
    # MFC entry does not change and no frame re-offers it.
    assert "ft_mr_kick();" in netdev


def test_an_address_change_asks_every_routed_group_again():
    """A routed copy leaves with its oif's address, which the derivation reads
    off the device, and no MFC event follows a change of it. The address
    change itself has to ask again, or the chain writes the old address until
    the next refresh happens to replace it -- and the plan comparison has to
    see the difference, or even that would not."""
    source = flowtable_source()
    netdev = function(source, "ft_netdev_event")
    arm = netdev[netdev.index("case NETDEV_CHANGEADDR:"):]
    arm = arm[:arm.index("break;")]
    assert "ft_mr_kick();" in arm
    assert "ether_addr_copy(src_mac, dev->dev_addr);" in function(source, "ft_mr_expand")
    assert "ether_addr_equal(a->src_mac, b->src_mac)" in function(source, "ft_mr_plan_same")
    # And a copy riding a bridged group: the route it publishes changes, and
    # the flow carrying it is rebuilt.
    assert "a->listener[i].src_mac" in function(source, "ft_mc_route_same")


def test_an_upper_change_asks_every_routed_group_again():
    """A VIF device enslaved to a VRF, or released from one, raises
    NETDEV_CHANGEUPPER and no MFC event, and keeps its group in software
    while it is in one (the first test proves the refusal). The upper change
    itself has to ask every group again, or an installed group keeps
    forwarding in hardware what ipmr now takes to the VRF's table until the
    next refresh."""
    netdev = function(flowtable_source(), "ft_netdev_event")
    arm = netdev[netdev.index("case NETDEV_CHANGEUPPER:"):]
    arm = arm[:arm.index("break;")]
    assert "ft_mr_kick();" in arm


def test_exit_drains_before_the_module_text_goes_away():
    """The worker and the delayed counter fold both hold pointers into this
    module. Unloading has to stop both and drain the groups, the queue and the
    VIF table, and it must do so after the FIB chain is unregistered so
    nothing can arrive while they drain.
    """
    source = flowtable_source()
    exit_body = function(source, "ask_flowtable_exit")
    assert "ft_mr_exit();" in exit_body
    assert exit_body.index("unregister_fib_notifier") < \
        exit_body.index("ft_mr_exit();"), (
        "the chain must be gone before the groups drain")

    mr_exit = function(source, "ft_mr_exit")
    assert "WRITE_ONCE(ft_mr_stopping, true)" in mr_exit
    assert "cancel_work_sync(&ft_mr_work)" in mr_exit, (
        "the worker must be stopped, not merely asked to stop")
    assert "cancel_delayed_work_sync(&ft_mr_stats)" in mr_exit
    assert "ft_mr_group_free(g)" in mr_exit
    assert "dev_put(ft_mr_vif[idx][i].dev)" in mr_exit, (
        "the VIF table pins a device per entry")
    assert "mr_cache_put(ev->mfc)" in mr_exit, (
        "a queued event holds the cache entry it names")

    # A failed load has exactly the same debt, because registering the
    # notifier replays every VIF and MFC entry that already exists.
    init = function(source, "ask_flowtable_init")
    assert "ft_mr_exit();" in init


# ------------------------------------------------- the learners' streams

def test_the_learners_share_streams_not_keys():
    """A routed root's port is never a bridge port and a bridged root's always
    is, in tables of their own, so neither learner can take a key from the
    other and there is no register between them. What they share is a stream
    that arrives on a bridge port and is also routed: the routed learner
    publishes its copies to the bridged group carrying it instead of
    installing a root of its own.
    """
    source = flowtable_source()
    assert "ft_mc_claim" not in source, "the address-pair register is gone"
    worker = function(source, "ft_mr_work_fn")
    # A parent on a bridge installs nothing: its copies are published, and
    # anything else takes back what it once published, folding what that
    # counted first -- before an entry of its own can be added and take the
    # baseline from zero.
    assert "ft_mr_publish(target, &plan)" in worker
    retire = worker.index("ft_mr_route_retire(target)")
    assert retire < worker.index("cdx_mc_group_add(&plan.spec, &hw)")
    assert "ft_mc_route_withdraw(" not in worker
    body = function(source, "ft_mr_route_retire")
    assert body.index("ft_mc_route_withdraw(") < body.index("mutex_lock(&ft_mr_lock)")
    assert "(installed || (state == FT_MR_PENDING && !via))" in worker, (
        "a group routed through a bridge must never reach cdx_mc_group_add")
    # Each learner keeps its own collisions: two MFC entries on one port with
    # different tags are one key whose root validates one stack. Asked before
    # the transaction, so a contested key costs nothing.
    assert "ft_mr_key_taken(target, &plan.spec)" in worker
    assert worker.index("ft_mr_key_taken(") < worker.rindex("cdx_ft_begin();")
    assert "FT_MR_REFUSED_CONTESTED" in worker
    taken = function(source, "ft_mr_key_taken")
    assert "o->in == spec->in" in taken and "o->hw" in taken
    # And a key given up is offered again in the same pass.
    assert worker.count("ft_mr_key_freed = true;") >= 2
    assert "g->state == FT_MR_REFUSED_CONTESTED" in worker


def test_the_routed_learner_reaches_the_bridged_one_only_through_its_door():
    """Publishing takes ft_mc_lock, so it happens with ft_mr_lock released,
    and freeing a group's route happens only after it is off the bridged
    learner's list, which is what clears every pointer to it there.
    """
    source = flowtable_source()
    publish = function(source, "ft_mr_publish")
    unlock = publish.index("mutex_unlock(&ft_mr_lock);")
    assert unlock < publish.index("ft_mc_route_publish(")
    taps = function(source, "ft_mr_publish_taps")
    assert taps.index("mutex_unlock(&ft_mr_lock);") < taps.index("ft_mc_taps_publish(")
    free = function(source, "ft_mr_group_free")
    # And what the route counted is folded while the group still holds the
    # MFC entry.
    assert free.index("ft_mr_route_retire(g)") < free.index("kfree(g->route)") < \
        free.index("mr_cache_put(g->mfc)")
    for name in ("ft_mc_route_publish", "ft_mc_route_withdraw", "ft_mc_taps_publish"):
        body = function(source, name)
        assert "mutex_lock(&ft_mc_lock)" in body and "ft_mr_lock" not in body
    # What the bridged learner reports back is read under a leaf, so the
    # routed learner may read it holding its own lock.
    state = function(source, "ft_mc_route_state")
    assert "spin_lock_bh(&ft_mc_route_lock)" in state and "mutex_lock" not in state


def test_the_taps_say_so_whenever_they_cannot_be_trusted():
    """A group a VIF receives is carried only with its route, and the taps are
    how the bridged learner knows a VIF receives it. Wherever this learner
    cannot say where its VIFs are -- a mirror a lost event invalidated, a
    policy rule that can send a stream to a table it does not mirror, before
    its first word -- the taps say they may be anywhere. And a bridge that
    went down, whose taps the bridged learner dropped, is published again.
    """
    source = flowtable_source()
    taps = function(source, "ft_mr_publish_taps")
    assert "ft_mr_resync_pending" in taps
    assert "ft_mr_policy[0] || ft_mr_policy[1]" in taps
    assert "static bool ft_mc_taps_overflow = true;" in source
    apply = function(source, "ft_mr_apply")
    rules = apply[apply.index("case FIB_EVENT_RULE_ADD:"):apply.index("case FIB_EVENT_VIF_ADD:")]
    assert "ft_mr_taps_stale = true;" in rules
    gone = function(source, "ft_mr_device_gone")
    assert "netif_is_bridge_master(dev)" in gone and "ft_mr_taps_stale = true;" in gone


def test_a_listener_is_its_whole_framing_not_its_port():
    """One port carries as many copies of a group as it has tag stacks, and
    the ingress is excluded on its framing rather than on its device.

    ft_parse() has applied that rule to a flow since the IPv6 increment --
    re-entering the ingress port is refused only when the two stacks match,
    because differing stacks are routing between VLANs on one link -- and the
    hardware enqueues back to the port a frame arrived on, measured as the
    hairpin double-NAT case. Multicast agreeing is the two paths saying the
    same thing.
    """
    source = flowtable_source()
    body = function(source, "ft_mr_listener")
    assert "add.dev == ingress->dev && add.vlans == ingress->vlans" in body, (
        "the ingress test must compare the framing, not just the device")
    assert "port == ingress" not in body
    assert "out[i].vlans == add.vlans" in body, (
        "two copies on one port with different tags are two listeners")
    # And the ingress walk has to produce a stack for that comparison.
    walk = function(source, "ft_mr_ingress_port")
    assert "in->vlan[i] = inner[n - 1 - i]" in walk, (
        "outermost first, as a listener's are")


def test_the_counter_fold_restates_the_units():
    """The classifier counts the L2 frame it matched; ip_mr_forward() counts
    skb->len, which is the L3 packet. Folding one into the other without the
    correction would make `ip -s mroute` read high by the framing on every
    frame -- the same restatement ft_l2_overhead() makes for a flow. The fold
    itself -- framing, adding rather than setting, lastuse -- is compiled and
    run by mroute_fold.py; this is what feeds it.
    """
    source = flowtable_source()
    # The framing is the entry's own ingress tags, or, for a group routed
    # through a bridge, what the bridged group carrying it reports: a daemon
    # ageing its routes by SIOCGETSGCNT must see a merged stream flow.
    counters = function(source, "ft_mr_counters")
    assert "*tags = g->in_tags;" in counters
    assert "ft_mc_route_state(g->route, c, tags, &series)" in counters
    # A route's count is taken from zero again only when its series says it
    # started again, never because the group derived its bridge anew.
    assert "ft_mr_route_baseline(g, series);" in counters
    assert "if (series == g->folded_series)" in function(source, "ft_mr_route_baseline")
    assert "plan->via && !g->via" not in function(source, "ft_mr_record")
    for caller in ("ft_mr_stats_fn", "ft_mr_rows"):
        assert "if (ft_mr_counters(g, &stats, &tags))" in function(source, caller)


def test_proc_reports_a_row_and_a_summary():
    """Statistics and state surface through standard tools, and /proc is the
    diagnostic beside them rather than the only door. Both have to be there:
    `ip mroute show` says offloaded, and this says why not.
    """
    source = flowtable_source()
    assert "ft_mr_rows(seq);" in function(source, "ft_mroute_show")
    # Levels in status, read under the transaction cdx_mc_group_ids()
    # asserts; counts in stats.
    status = function(source, "ft_status_show")
    stats = function(source, "ft_stats_show")
    for key in ("mroute_groups", "mroute_installed", "mroute_policy_rules",
                "mroute_ruleset_settled",
                # The group ids both learners draw on, per family, and how
                # many there are: what a refused-failed group ran out of.
                "mcast_group_ids4", "mcast_group_ids6", "mcast_group_id_slots"):
        assert f'"{key}"' in status, f"{key} missing from the status"
    for key in ("mroute_refused", "mroute_install_errors",
                # Entries the per-family group cap turned away (A309).
                "mroute_capped",
                "mroute_xfrm_changes", "mroute_ruleset_changes",
                "mroute_confirm_errors",
                "mroute_port_probe_errors", "mroute_xtables_changes"):
        assert f'"{key}"' in stats, f"{key} missing from the stats"
    assert "cdx_ft_begin();" in status and "cdx_ft_begin" not in stats
    assert "cdx_mc_group_ids(AF_INET, &id_slots)" in status
    assert "cdx_mc_group_ids(AF_INET6, NULL)" in status
    # Read under the transaction every add and delete runs under, from the
    # arrays GetNewMcastGrpId() hands ids out of, and none once exit freed
    # them.
    backend = (ROOT / "cdx/dpa_control_mc.c").read_text()
    ids = function(backend, "cdx_mc_group_ids")
    for needle in ("cdx_ft_assert_held();", "ids = mc6grp_ids;", "n = max_mc6grp_ids;",
                   "ids = mc4grp_ids;", "n = max_mc4grp_ids;", "if (!ids)\n\t\tn = 0;"):
        assert needle in ids, needle
    assert 'EXPORT_SYMBOL_NS_GPL(cdx_mc_group_ids, "ASK_CDX_FLOWTABLE");' in backend
    rows = function(source, "ft_mr_rows")
    for field in ("family=", "table=", "group=", "src=", "in=", "oifs=",
                  "listeners=", "state=", "unconfirmed=", "adds=", "packets=",
                  "bytes="):
        assert field in rows, f"{field} missing from the row"
    # The group's own count of entries added, not the global refusal count:
    # a swap and a withdrawal-and-re-add end on the same row otherwise, and
    # any unrelated group can move mroute_refused.
    assert "g->adds, stats.packets" in rows
    assert "g->adds++;" in function(source, "ft_mr_record")
    # Every unseen oif is named, however many VIFs there are: written name
    # by name, never through a buffer that could cut the list short.
    assert "ft_mr_unconfirmed(seq, g);" in rows
    assert "scnprintf" not in function(source, "ft_mr_unconfirmed")
    # A read is also a fold, so the two surfaces never disagree.
    assert "ft_mr_fold(g, &stats, tags)" in rows


# ------------------------------------------------ what Linux itself forwarded

def test_a_group_is_carried_only_where_linux_forwards_it():
    """The MFC says where ipmr sends a stream, not whether the firewall lets
    it go, and a hardware entry replicates where no hook runs again. So a
    copy has to be seen leaving each oif at POST_ROUTING, after every filter
    and NAT hook, before the group is carried. What every packet pays at that
    hook is the multicast test; a forwarded copy of a group, one lookup.
    """
    source = flowtable_source()
    hook = function(source, "ft_mr_confirm_hook")
    for family, test, mark in (
            ("AF_INET", "ipv4_is_multicast(iph->daddr)",
             "IPCB(skb)->flags & IPSKB_FORWARDED"),
            ("AF_INET6", "ipv6_addr_is_multicast(&ip6h->daddr)",
             "IP6CB(skb)->flags & IP6SKB_FORWARDED")):
        call = hook.index(f"ft_mr_confirm_seen({family},")
        assert hook.index(test) < hook.index(mark) < call
        # Where the copy came from: the device ipmr saw it arrive on.
        assert hook.index("skb->skb_iif", call) < hook.index(";", call)
    assert "state->out->ifindex" in hook
    assert hook.count("return NF_ACCEPT;") == 4 and "NF_DROP" not in hook
    ops = source[source.index("static struct nf_hook_ops ft_mr_confirm_ops[2]"):]
    ops = ops[:ops.index("};\n")]
    assert ops.count(".hooknum = NF_INET_POST_ROUTING") == 2
    assert ".priority = NF_IP_PRI_LAST" in ops and ".priority = NF_IP6_PRI_LAST" in ops

    # Confirmations are good for one ruleset: nftables' commit counter and
    # the cursor the rules are read through; and for one parent, which a
    # copy from any other confirms nothing for.
    read = function(source, "ft_mr_ruleset_read")
    assert "smp_load_acquire(&init_net.nft.base_seq)" in read
    assert "READ_ONCE(init_net.nft.gencursor)" in read
    seen = function(source, "ft_mr_confirm_seen")
    assert seen.index("READ_ONCE(ft_mr_gen_open)") < seen.index("ft_mr_ruleset_current()") < \
        seen.index("w->parent != iif") < seen.index("test_and_set_bit(i, &w->seen)")
    arm = function(source, "ft_mr_watch_arm")
    assert "old->parent == plan->parent" in arm and "w->parent = plan->parent;" in arm
    assert "old->parent == w->parent ? READ_ONCE(old->seen) : 0" in arm
    # Re-arming closes, waits out every copy in hand, clears, reads the
    # ruleset and starts timing it. Opening waits for it to have stood still
    # and for the commit behind it to be applied whole, waits out every copy
    # judged before that, and opens only if it still stands.
    sync = function(source, "ft_mr_ruleset_sync")
    close = sync[sync.index("WRITE_ONCE(ft_mr_gen_open, false);"):]
    steps = ["WRITE_ONCE(ft_mr_gen_open, false);", "synchronize_rcu();",
             "WRITE_ONCE(w->seen, 0);", "ft_mr_ruleset_read(&seq, &cursor);",
             "ft_mr_gen_since = jiffies;"]
    at = [close.index(s) for s in steps]
    assert at == sorted(at) and "WRITE_ONCE(ft_mr_gen_open, true);" not in close
    opening = sync[:sync.index("WRITE_ONCE(ft_mr_gen_open, false);")]
    steps = ["ft_mr_gen_armed && ft_mr_ruleset_current()",
             "time_before(jiffies, ft_mr_gen_since + FT_MR_RULESET_SETTLE)",
             "if (ft_mr_ruleset_applying())", "synchronize_rcu();",
             "if (ft_mr_ruleset_current())", "WRITE_ONCE(ft_mr_gen_open, true);"]
    at = [opening.index(s) for s in steps]
    assert at == sorted(at)
    # The commit's mark is the kernel's own reader, next to the pair in
    # struct net: no symbol from nf_tables, and read after the pair.
    assert "nft_commit_in_progress(&init_net)" in function(source, "ft_mr_ruleset_applying")

    # The worker follows the ruleset first, watches a group once its oifs
    # are known, and decides its state from the confirmations before it
    # decides whether the chain it has is the same.
    worker = function(source, "ft_mr_work_fn")
    assert "ft_mr_ruleset_sync()" in worker
    assert worker.index("ft_mr_derive(target, &plan)") < \
        worker.index("ft_mr_watch_arm(target, &plan)") < \
        worker.index("state = ft_mr_admit(target, &plan)") < worker.index("same = installed &&")
    admit = function(source, "ft_mr_admit")
    # br_netfilter passes a routed copy untouched: it has no physoutdev.
    assert "ft_bridge_hooked_routed(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING))" in admit
    assert "if (ft_mr_observer_followed(g->family) || ft_mr_bpf_hooked(g->family))" in admit
    assert "return FT_MR_UNCONFIRMED;" in admit and "ft_mr_watch_complete(g->watch)" in admit
    # A ruleset commit is looked for while any group exists, and a settling
    # ruleset when it will have settled.
    assert "queue_delayed_work(cdx_ctl_wq, &ft_mr_ruleset,\n\t\t\t\t\t   FT_MR_RULESET_INTERVAL)" in worker
    assert "mod_delayed_work(cdx_ctl_wq, &ft_mr_ruleset,\n\t\t\t\t\t ft_mr_ruleset_wait())" in worker
    poll = function(source, "ft_mr_ruleset_fn")
    assert "!READ_ONCE(ft_mr_gen_open)" in poll and "queue_work(cdx_ctl_wq, &ft_mr_work)" in poll

    # The watch goes with its group, and teardown takes the hook down before
    # the worker and the table go, and again after anything the worker did.
    assert "ft_mr_watch_drop(g);" in function(source, "ft_mr_group_free")
    exit_body = function(source, "ft_mr_exit")
    assert exit_body.index("ft_mr_confirm_sync();") < exit_body.index("cancel_work_sync(&ft_mr_work)") < \
        exit_body.rindex("ft_mr_confirm_sync();")
    assert exit_body.count("cancel_delayed_work_sync(&ft_mr_ruleset)") == 2
    sync_hook = function(source, "ft_mr_confirm_sync")
    assert "READ_ONCE(ft_mr_stopping)" in sync_hook and "synchronize_net();" in sync_hook


def test_the_kernel_marks_a_commit_until_it_is_applied():
    """A commit moves the generation, then goes on applying itself: chain
    policies, element timeouts, set backend updates. The learner may not
    take a ruleset as settled until that is over, and only nf_tables knows.
    So the kernel marks the commit from just before the generation is
    published -- ordered by the publishing release -- until the last set
    update is in, cleared with a release the learner's acquire pairs with;
    and the mark sits beside the pair in struct net, read inline."""
    patch = (kernel_line.patches() / "139-netfilter-nftables-commit-in-progress.patch").read_text()
    sections = dict(re.findall(r"\+\+\+ b/(\S+)\n(.*?)(?=\ndiff --git |\Z)", patch, re.S))
    commit = sections["net/netfilter/nf_tables_api.c"]
    assert commit.index("+\tWRITE_ONCE(net->nft.commit_applying, 1);") < \
        commit.index(" \tsmp_store_release(&net->nft.base_seq, base_seq);")
    assert commit.index(" \tnft_set_commit_update(&set_update_list);") < \
        commit.index("+\tsmp_store_release(&net->nft.commit_applying, 0);") < \
        commit.index(" \tnft_commit_notify(net, NETLINK_CB(skb).portid);")
    assert "+\treturn smp_load_acquire(&net->nft.commit_applying);" in \
        sections["include/net/netfilter/nf_tables.h"]
    assert "+\tu8\t\t\tcommit_applying;" in sections["include/net/netns/nftables.h"]
    # Every build applies it; meta-ask lists its patches one by one.
    recipe = kernel_line.recipe().read_text()
    listed = re.findall(r"file://(\d+)-\S+\.patch", recipe)
    assert "139" in listed and listed == sorted(listed)


def test_legacy_tables_and_tc_are_judged_as_well():
    """A confirmed group is carried only if nothing outside nftables could
    tell its packets apart either. iptables-legacy is walked by the kernel,
    first, under the same RCU section as the nftables walk, and its tables
    are read the way the packet path reads them, inside an xt_recseq section
    a replacement waits out; every table change moves a count the learner
    follows. tc is judged by the learner, before any walk and whatever the
    confirmations say, since neither confirms nor generation describes it."""
    source = flowtable_source()
    admit = function(source, "ft_mr_admit")
    at = [admit.index(s) for s in (
        "if (plan->via && ft_bridge_hooked_routed(BIT(NF_BR_LOCAL_IN)))",
        "ft_mr_observer_followed(g->family) || ft_mr_bpf_hooked(g->family)",
        "ft_mr_tc_filtered(plan)",
        "if (!ft_mr_ruleset_current())", "ft_mr_watch_complete(g->watch)",
        "ft_mr_ports_matter(g, plan, &why)")]
    assert at == sorted(at)
    assert "return FT_MR_REFUSED_TC;" in admit and "return why;" in admit
    matter = function(source, "ft_mr_ports_matter")
    assert matter.index("rcu_read_lock();") < \
        matter.index("rc = ft_mr_xt_dependent(&probe);") < \
        matter.index("*why = FT_MR_REFUSED_XTABLES;") < \
        matter.index("rc = nft_port_dependent(&init_net, &probe);") < \
        matter.index("rcu_read_unlock();")
    assert "nf_xt_port_dependent(" not in matter
    # While a table is being replaced the count is odd, and the walk could
    # read either table: the group stays in software until it is even.
    xt_dependent = function(source, "ft_mr_xt_dependent")
    assert xt_dependent.index("if (nf_xt_seq(&init_net) & 1)\n\t\treturn 1;") < \
        xt_dependent.index("return nf_xt_port_dependent(&init_net, probe);")
    # The count is read before the worker walks anything, so a change after
    # the read moves it again; the poll wakes the worker when it moved, and
    # the learner starts from the tables as they stand.
    worker = function(source, "ft_mr_work_fn")
    assert worker.index("xt_seq = nf_xt_seq(&init_net);") < \
        worker.index("WRITE_ONCE(ft_mr_recheck, true);\n\t}") < \
        worker.index("state = ft_mr_admit(target, &plan)")
    assert "ft_mr_xtables_changes++;" in worker
    assert "nf_xt_seq(&init_net) != READ_ONCE(ft_mr_xt_seen)" in \
        function(source, "ft_mr_ruleset_fn")
    assert "ft_mr_xt_seen = nf_xt_seq(&init_net);" in source
    # tc's stack walk: the input side ingress, every output egress, every
    # device below either, XDP on the input side alone.
    filtered = function(source, "ft_mr_tc_filtered")
    assert "ft_dev_stack_tc_soft(dev, true)" in filtered
    assert "ft_dev_stack_tc_soft(dev, false)" in filtered
    assert "netdev_walk_all_lower_dev(dev, ft_tc_lower, &priv);" in \
        function(source, "ft_dev_stack_tc_soft")
    dev = function(source, "ft_dev_tc_soft_for")
    assert dev.index("if (ingress)") < dev.index("dev_xdp_prog_count(dev)")
    # The plain question excepts no police filter: none meters a multicast
    # stream.
    assert "return ft_dev_tc_soft_for(dev, ingress, 0);" in function(source, "ft_dev_tc_soft")
    # Only an egress DSCP filter is the hardware's own: the port's rate
    # limiter never meters a multicast frame.
    htb = (ROOT / "cdx/cdx_htb.c").read_text()
    assert "return !ingress && cdx_dscp_mirrored(dev, cookie);" in \
        function(htb, "cdx_tc_filter_mirrored")

    patch = (kernel_line.patches() / "148-netfilter-port-probe.patch").read_text()
    sections = dict(re.findall(r"\+\+\+ b/(\S+)\n(.*?)(?=\ndiff --git |\Z)", patch, re.S))
    kernel = kernel_source()

    def after(path, name, line):
        body = function((kernel / path).read_text(), name)
        return body[body.index(line):]

    # Where a table's hooks are built and registered: by xt_register_table()
    # itself, which also waits out a failed registration's readers (6.12.117
    # on, 6.18), or by each family's registration, which patch 148 makes
    # wait (6.12 before). And where the table goes on removal: freed by
    # xt_unregister_table() (6.12.117 on), or by the family's own removal
    # after it (6.18).
    x_tables = (kernel / "net/netfilter/x_tables.c").read_text()
    xt_hooks = "nf_register_net_hooks(" in function(x_tables, "xt_register_table")
    xt_frees = (re.search(r"\bxt_unregister_table\(struct xt_table \*table\)", x_tables) is not None
                and "kfree(table);" in function(x_tables, "xt_unregister_table"))
    for path, prefix in (("net/ipv4/netfilter/ip_tables.c", "ipt"),
                         ("net/ipv6/netfilter/ip6_tables.c", "ip6t")):
        body = sections[path]
        walk = body[body.index(f"+static int {prefix}_probe_table("):]
        walk = walk[:walk.index("\n+}\n")]
        assert walk.index("+\t\tlocal_bh_disable();") < \
            walk.index("+\t\taddend = xt_write_recseq_begin();") < \
            walk.index("+\t\tprivate = READ_ONCE(table->private);") < \
            walk.index("+\t\txt_write_recseq_end(addend);") < \
            walk.index("+\t\tlocal_bh_enable();")
        # Every change to the family's tables is counted, and nowhere else:
        # a replacement as a seqcount write, odd from before
        # xt_replace_table() publishes it until it has waited out the old
        # table's readers (A552); a registration once its hooks are in --
        # the NAT table's has none of its own -- and a removal once the
        # table is freed, each by two. A registration that fails halfway
        # waits out the readers of the hooks it did register before the
        # table and its ops are freed.
        counted = "+\tnf_xt_changed(net);"
        assert body.count("nf_xt_changed(net);") == (2 if xt_hooks else 3), path
        assert body.count("nf_xt_change_begin(net);") == 1, path
        assert body.count("nf_xt_change_end(net);") == 1, path
        replace = _hunk_in(body, "__do_replace(")
        _ordered(replace, "+\tnf_xt_change_begin(net);",
                 " \toldinfo = xt_replace_table(t, num_counters, newinfo, &ret);",
                 "+\tnf_xt_change_end(net);", " \tif (!oldinfo)")
        if xt_hooks:
            _ordered(_hunk_in(body, f"__{prefix}_unregister_table("),
                     " \txt_free_table_info(private);",
                     *(() if xt_frees else (" \tkfree(table);",)), counted)
            register = next(h for head, h in _hunks(body)
                            if f"int {prefix}_register_table(" in head)
            _ordered(register, " \t\treturn PTR_ERR(new_table);", counted, " \treturn ret;")
        else:
            _ordered(_hunk_in(body, f"__{prefix}_unregister_table("),
                     " \txt_free_table_info(private);", counted)
            register = [h for h in _hunks(body) if f"int {prefix}_register_table(" in h[0]]
            nat = next(h for _, h in register if "template_ops" in h)
            _ordered(nat, "+\tif (!template_ops) {", "+\t\tnf_xt_changed(net);", " \t\treturn 0;")
            hooked = next(h for _, h in register if "nf_register_net_hooks" in h)
            hooked = hooked[hooked.index(" \tret = nf_register_net_hooks(net, ops, num_ops);"):]
            _ordered(hooked, " \tret = nf_register_net_hooks(net, ops, num_ops);",
                     "+\tif (ret != 0) {", "+\t\tsynchronize_rcu();", " \t\tgoto out_free;",
                     counted, " \treturn ret;")
            assert "+\t\tops[i].hook_ops_type = NF_HOOK_OP_XTABLES;" in body
        hook = f"nf_{prefix}_probe_hook"
        assert f"+\trcu_assign_pointer({hook}, &{prefix}_probe_hook);" in body
        unpublish = body.index(f"+\tRCU_INIT_POINTER({hook}, NULL);")
        assert unpublish < body.index("+\tsynchronize_rcu();", unpublish)
    # A match or statement that drops a packet itself cannot be taken for
    # one that only decides, in either walk: x_tables' hashlimit drops one it
    # has no bucket for, connlimit and nftables' ct count one they cannot
    # count, recent one it cannot record.
    xt = sections["net/netfilter/x_tables.c"]
    # Where x_tables builds a table's hooks itself it types them there, so
    # the probe finds the table behind a hook whatever function runs it.
    if xt_hooks:
        assert "+\t\t\tops[i].hook_ops_type = NF_HOOK_OP_XTABLES;" in xt
    pure = xt[xt.index("+static const char *const xt_probe_pure[] = {"):]
    pure = pure[:pure.index("+};")]
    assert '"limit"' in pure
    for name in ("hashlimit", "connlimit", "recent", "connlabel", "socket"):
        assert f'"{name}"' not in pure, name
    probe = sections["net/netfilter/nf_tables_port_probe.c"]
    breaks = probe[probe.index("+static const char * const nft_probe_breaks[] = {"):]
    breaks = breaks[:breaks.index("+};")]
    assert '"limit"' in breaks and '"connlimit"' not in breaks
    core = sections["net/netfilter/core.c"]
    assert "+EXPORT_SYMBOL_GPL(nf_xt_port_dependent);" in core
    assert "+\treturn hook ? hook->port_dependent(net, probe) : 0;" in core
    # The walk finds the iptables-legacy NAT tables behind the NAT core's
    # hooks, typed NF_HOOK_OP_NAT, through their public private data: typed
    # by Linux in the templates nf_nat_register_fn() copies, the struct in
    # linux/netfilter.h, and the hook dump expanding them itself (6.18.65 on),
    # or by patch 148, which moves the struct and has the dump skip them.
    nat = sections.get("net/netfilter/nf_nat_core.c", "")
    dump = sections["net/netfilter/nfnetlink_hook.c"]
    assert "+\tcase NF_HOOK_OP_XTABLES:" in dump
    proto = (kernel / "net/netfilter/nf_nat_proto.c").read_text()
    templates = [entry for family in ("ipv4", "ipv6") for entry in re.findall(
        r"^\t\{\n(.*?)^\t\},$",
        proto[proto.index(f"static const struct nf_hook_ops nf_nat_{family}_ops[] = {{"):]
        .split("\n};", 1)[0], re.M | re.S)]
    typed = [entry for entry in templates if ".hook_ops_type\t= NF_HOOK_OP_NAT," in entry]
    if typed:
        # Every hook of either family, or one would be found untyped and the
        # NAT tables behind it missed.
        assert len(templates) == 8 and typed == templates, templates
        assert "struct nf_nat_lookup_hook_priv {" in \
            (kernel / "include/linux/netfilter.h").read_text()
        assert "nfnl_hook_dump_nat(" in (kernel / "net/netfilter/nfnetlink_hook.c").read_text()
        assert "NF_HOOK_OP_NAT" not in nat + dump
    else:
        assert "+\t\t\tnat_ops[i].hook_ops_type = NF_HOOK_OP_NAT;" in nat
        assert "-struct nf_nat_lookup_hook_priv {" in nat
        assert "+\tcase NF_HOOK_OP_NAT:" in dump
    # What the probe reads under RCU goes only after a grace period: a table
    # registration that fails halfway waits out the readers of the hooks it
    # did register before freeing them, the NAT core's hook ops go by RCU on
    # unregistration and when a registration fails halfway, as their private
    # data does, and a NAT table whose lookups failed halfway is freed only
    # once the readers of the lookups that did register are gone. Linux
    # provides all of it where x_tables registers the hooks (6.18); before,
    # patch 148 does.
    if xt_hooks:
        _ordered(after("net/netfilter/x_tables.c", "xt_register_table",
                       "ret = nf_register_net_hooks(net, ops, num_ops);"),
                 "synchronize_rcu();", "goto out;", "kfree(ops);")
        failed = after("net/netfilter/nf_nat_core.c", "nf_nat_register_fn",
                       "ret = nf_register_net_hooks(net, nat_ops, ops_count);")
        # By a label after the function's return (6.18), or freed in place
        # before the failure returns (6.12.117 on): by RCU either way.
        if "goto err_free_hooks;" in failed:
            _ordered(failed, "goto err_free_hooks;", "err_free_hooks:",
                     "kfree_rcu(priv, rcu_head);", "kfree_rcu(nat_ops, rcu);")
        else:
            _ordered(failed, "if (ret < 0) {", "kfree_rcu(priv, rcu_head);",
                     "kfree_rcu(nat_ops, rcu);\n\t\t\treturn ret;")
        unregistered = after("net/netfilter/nf_nat_core.c", "nf_nat_unregister_fn",
                             "nf_unregister_net_hooks(net, nat_ops, ops_count);")
        _ordered(unregistered, "kfree_rcu(priv, rcu_head);", "kfree_rcu(nat_ops, rcu);")
        assert "kfree(nat_ops)" not in failed + unregistered
        for path, init, prefix, family in (
                ("net/ipv4/netfilter/iptable_nat.c", "iptable_nat_table_init", "ipt", "IPV4"),
                ("net/ipv6/netfilter/ip6table_nat.c", "ip6table_nat_table_init", "ip6t", "IPV6")):
            # Linux's own wait, behind taking the table out of the list
            # (6.18), or patch 148's (6.12).
            lookups = after(path, init, f"ret = {prefix}_nat_register_lookups(net);")
            pre_exit = f"xt_unregister_table_pre_exit(net, NFPROTO_{family}, \"nat\");"
            _ordered(lookups, "if (ret < 0) {", *((pre_exit,) if pre_exit in lookups else ()),
                     "synchronize_rcu();", f"{prefix}_unregister_table_exit(net, \"nat\");")
    else:
        failed = next(text for head, text in _hunks(nat) if "nf_nat_register_fn(" in head and
                      "nf_register_net_hooks" in text)
        _ordered(failed, " \t\tret = nf_register_net_hooks(net, nat_ops, ops_count);",
                 " \t\t\tmutex_unlock(&nf_nat_proto_mutex);", "+\t\t\tsynchronize_rcu();",
                 " \t\t\t\tkfree(nat_ops[i].priv);", " \t\t\tkfree(nat_ops);")
        _ordered(nat, "-\t\tkfree(nat_ops);", "+\t\tkvfree_rcu_mightsleep(nat_ops);")
        for path, prefix in (("net/ipv4/netfilter/iptable_nat.c", "ipt"),
                             ("net/ipv6/netfilter/ip6table_nat.c", "ip6t")):
            _ordered(sections[path], f" \tret = {prefix}_nat_register_lookups(net);",
                     "+\tif (ret < 0) {", "+\t\tsynchronize_rcu();",
                     f" \t\t{prefix}_unregister_table_exit(net, \"nat\");")
    assert "+\tatomic_t xt_seq;" in sections["include/net/netns/netfilter.h"]
    # One writer at a time, across families and namespaces, so the count is
    # odd exactly while a change is being made: odd before anything it
    # publishes, even again released after everything it did.
    core = sections["net/netfilter/core.c"]
    begin = core[core.index("+void nf_xt_change_begin(struct net *net)"):]
    _ordered(begin, "+\tmutex_lock(&nf_xt_seq_mutex);", "+\tatomic_inc(&net->nf.xt_seq);",
             "+\tsmp_mb__after_atomic();", "+EXPORT_SYMBOL_GPL(nf_xt_change_begin);")
    end = core[core.index("+void nf_xt_change_end(struct net *net)"):]
    _ordered(end, "+\tatomic_inc_return_release(&net->nf.xt_seq);",
             "+\tmutex_unlock(&nf_xt_seq_mutex);", "+EXPORT_SYMBOL_GPL(nf_xt_change_end);")
    _ordered(sections["include/net/netfilter/nf_port_probe.h"],
             "+static inline void nf_xt_changed(struct net *net)",
             "+\tnf_xt_change_begin(net);", "+\tnf_xt_change_end(net);")


def test_nothing_that_can_drop_a_copy_runs_after_the_observer(tmp_path):
    """The observer is last by priority, but at an equal priority netfilter
    puts a later registration first, so an nftables chain that held the last
    priority when the observer registered runs after it and can still drop
    what it confirmed. Such a chain keeps the group in software; conntrack's
    confirmation, the kernel's own, does not. No BPF program can be there: a
    netfilter BPF link refuses the last priority. But one anywhere a copy
    passes can judge it by its ports, and nothing reads it, so it keeps the
    family's groups in software wherever it is."""
    source = flowtable_source()
    (tmp_path / "mroute_confirm_order.inc").write_text(
        function(source, "ft_mr_observer_followed") + function(source, "ft_mr_bpf_hooked"))
    binary = tmp_path / "mroute_confirm_order"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("mroute_confirm_order.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
