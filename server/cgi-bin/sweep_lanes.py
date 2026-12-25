"""Where the sweeps that wait on hosts somebody else runs do their waiting (8.0.5).

A sweep that polls SNMP hosts, reads appliance configurations or pings agentless hosts can wait minutes for one slow host. `run` takes the
sweep's hosts grouped by tenant. In the scheduler (inside `detached()`), each group gets a thread of its own, at most one at a time for each
sweep and tenant, and nothing waits for it: a group still at work is left to it, and its hosts wait for the next run. So no tenant, however
many slow hosts it adds, holds the other scheduled sweeps or another tenant's hosts. Anywhere else (a request that runs the sweeps itself, a
test) the groups run one after another on the calling thread.

`later` does the same for a send to an address that an account chose (a personal webhook or push address). In the scheduler, in its lanes and
in a request of the app server (inside `queueing()`), the send goes to a queue of its own, one for each tenant, worked by one thread, so what
raised the alert does not wait for it. The thread takes turns between the accounts that have sends waiting, so one account's slow address
holds up its own sends and adds one delivery to the wait of the others. A process that ends waits up to EXIT_WAIT_S for the queues. Anywhere
else the send runs where it is.
"""

import atexit
import collections
import contextlib
import sys
import threading
import time

QUEUE_MAX = 1000  # sends one turn (an account) may have waiting in a queue; `later` says no to more
QUEUE_ALL_MAX = 10000  # and one queue altogether
EXIT_WAIT_S = 10

_mode = threading.local()
# (sweep, tenant) -> the thread at work on it: taken out when another group starts and it has ended
_at_work: dict[tuple, threading.Thread] = {}
# key -> the _Queue of what is waiting, present while a thread works it
_queues: dict[object, "_Queue"] = {}
# key -> that thread: taken out when another queue starts and it has ended
_workers: dict[object, threading.Thread] = {}
_lock = threading.Lock()


@contextlib.contextmanager
def detached(on=True):
    """Runs started by this thread inside the block are not waited for (the scheduler's loop)."""
    was = getattr(_mode, "detached", False)
    _mode.detached = on
    try:
        yield
    finally:
        _mode.detached = was


def is_detached():
    return getattr(_mode, "detached", False)


@contextlib.contextmanager
def queueing():
    """What this thread gives `later` inside the block is queued (a request of the app server)."""
    was = getattr(_mode, "queueing", False)
    _mode.queueing = True
    try:
        yield
    finally:
        _mode.queueing = was


class _Queue:
    """The jobs waiting in one queue, by turn: the worker takes one job of each turn in turn, each turn's jobs in the order they came."""

    def __init__(self):
        self.turns = collections.OrderedDict()  # turn -> its jobs, the next turn first
        self.size = 0

    def put(self, turn, job):
        waiting = self.turns.get(turn)
        if self.size >= QUEUE_ALL_MAX or len(waiting or ()) >= QUEUE_MAX:
            return False
        if waiting is None:
            waiting = self.turns[turn] = collections.deque()
        waiting.append(job)
        self.size += 1
        return True

    def take(self):
        turn, waiting = next(iter(self.turns.items()))
        job = waiting.popleft()
        if waiting:
            self.turns.move_to_end(turn)
        else:
            del self.turns[turn]
        self.size -= 1
        return job


def later(key, job, around=contextlib.nullcontext, turn=""):
    """`job()` on the thread of the queue `key` when this thread queues (in the scheduler, its lanes and a request of the app server), else
    here. `turn` is whose job it is: the queue takes turns between them. `around()` is what that thread needs while it works. False when the
    queue is full and the job was not taken."""
    if not (is_detached() or getattr(_mode, "queueing", False)):
        job()
        return True
    with _lock:
        queue = _queues.get(key)
        if queue is not None:
            return queue.put(turn, job)
        for done in [k for k, worker in _workers.items() if not worker.is_alive()]:
            del _workers[done]
        queue = _queues[key] = _Queue()
        queue.turns[turn], queue.size = collections.deque([job]), 1
        thread = threading.Thread(target=_work, args=(key, around), name="rp-queue", daemon=True)
        try:
            thread.start()
        except RuntimeError:  # the interpreter is ending: no new thread
            del _queues[key]
            thread = None
        else:
            _workers[key] = thread
    if thread is None:
        job()
    return True


def _work(key, around):
    try:
        with around():
            while True:
                with _lock:
                    queue = _queues.get(key)
                    if queue is None or not queue.size:
                        _queues.pop(key, None)  # the next job starts a new thread
                        return
                    job = queue.take()
                try:
                    job()
                except Exception as e:
                    sys.stderr.write(
                        f"[remotepower] a queued send failed: {e.__class__.__name__}: {e}\n"
                    )
    except Exception as e:
        sys.stderr.write(f"[remotepower] a send queue stopped: {e.__class__.__name__}: {e}\n")
        with _lock:
            _queues.pop(key, None)


def run(sweep, groups, work, around=contextlib.nullcontext):
    """`work(items)` for each group of `groups` ({tenant: items}). `around(tenant)` is what a thread of its own needs for the time it runs
    (its request state and its connections). Returns the tenants whose group was left out because their last run is still at work.
    """
    if not is_detached():
        for items in groups.values():
            work(items)
        return []

    def lane(tenant, items):
        _mode.queueing = True  # an alert that a lane raises is sent from its queue too
        try:
            with around(tenant):
                work(items)
        except Exception as e:
            sys.stderr.write(f"[remotepower] {sweep} failed: {e.__class__.__name__}: {e}\n")

    busy = []
    for tenant, items in groups.items():
        with _lock:
            for done in [key for key, thread in _at_work.items() if not thread.is_alive()]:
                del _at_work[done]
            if (sweep, tenant) in _at_work:
                busy.append(tenant)
                continue
            thread = threading.Thread(
                target=lane, args=(tenant, items), name=f"rp-lane-{sweep}", daemon=True
            )
            thread.start()
            _at_work[(sweep, tenant)] = thread
    return busy


def wait(seconds=None):
    """Join the lanes and then the queue threads at work (tests)."""
    with _lock:
        lanes = list(_at_work.values())
    for thread in lanes:
        thread.join(seconds)
    with _lock:  # after the lanes: they may have queued more
        senders = list(_workers.values())
    for thread in senders:
        thread.join(seconds)
    return not any(thread.is_alive() for thread in lanes + senders)


def _finish_queues():
    """A process that ends (a web worker recycled, the scheduler stopped) gives the queued sends EXIT_WAIT_S."""
    with _lock:
        senders = list(_workers.values())
    deadline = time.monotonic() + EXIT_WAIT_S
    for thread in senders:
        thread.join(max(0.0, deadline - time.monotonic()))


atexit.register(_finish_queues)
