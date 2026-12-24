# Draft note for #645 — `upatch unload` and the removal window

*(written 2026-12-19 from reading the #645 body and `builtin-upatch.c`
context; nothing sent anywhere. Ryan's to decide whether it is worth posting.)*

## The claim I can support from the report

#645 reports that `shirudo upatch unload` prints `detached and unpinned`
after removing the upatch's pins (`builtin-upatch.c:4435-4443`), but the
kernel finishes detaching later, so for roughly 100-400 ms the upatch still
blocks. The reporter used app-sandbox on a signed arm64 test VM with a
bpf-next kernel and repeated load/unload/blocked-action 50 times.

Two things follow, and I think both are worth writing down before they harden
into folklore:

1. **The CLI's success message is not the state change it names.** "Detached"
   is a word users and scripts will act on. A tool that reports an action as
   complete a few hundred milliseconds before it is complete is asking for a
   bug in someone's teardown script or a flaky test in someone's CI. The
   reporter lists exactly that: "a script that unloads an upatch and right
   away does something it blocks can fail" and "tests that check behaviour
   right after unload are flaky".

2. **It is the safe direction, and the docs should say so.** The upatch never
   stops enforcing early — it can only over-enforce, briefly. For a protection
   tool that is the right trade. That is worth stating explicitly, because
   "the shield was still on for 200 ms after I detached it" is exactly the
   kind of observation that makes operators distrust a runtime if nobody has
   explained it.

## What I would write, if the maintainers want it

Two independent, small changes; either is defensible on its own.

**a) Documentation (cheapest, no code).** In the upatch reference and the
system-hardening guide, state that removal is asynchronous: the pins go away
when `unload` returns, the BPF programs stop attaching shortly after, and
enforcement may persist for a short window after the message. Say that the
window is bounded and only ever over-blocks.

**b) An explicit "settled" signal (bigger, better).** Make unload able to
report when the upatch is actually gone, rather than when its pins are gone.
Something like `shirudo upatch unload --wait` that blocks until the kernel
reports the upatch's programs detached, with a timeout, so a script can get a
real answer and a human can still get the fast path. This needs kernel-side
work to know "detached" authoritatively, which is why it is the bigger of the
two — and why (a) is worth doing regardless.

## What I did not verify

I could not test any of this here: this container cannot load eBPF programs or
run the shirudo VM, so the 100-400 ms figure is the reporter's measurement,
not mine. I have not read `builtin-upatch.c:4435-4443` in the tree to confirm
what `unload` does beyond removing pins — that part is the reporter's
citation, and it is specific enough that I trust it, but I am not claiming to
have checked it.