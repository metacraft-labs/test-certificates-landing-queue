"""A landing queue for concurrently pushed branches.

The queue merges registered branches onto a landing branch in batches, runs
the project's checks once on the result, and lands it with a compare-and-swap
push. Each project describes its own rules in a plug-in file
(:mod:`landing_queue.plugin`).
"""
