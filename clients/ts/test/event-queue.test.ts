import { describe, expect, it } from "vitest";
import { EventQueue } from "../src/client/tunnel.js";
import type { ClientEvent } from "../src/client/types.js";

describe("EventQueue", () => {
  it("bounds buffered events and drops the oldest", async () => {
    const queue = new EventQueue(2);
    const events: ClientEvent[] = [
      { type: "connecting", attempt: 1 },
      { type: "connecting", attempt: 2 },
      { type: "connecting", attempt: 3 },
    ];
    for (const event of events) queue.push(event);
    const iterator = queue[Symbol.asyncIterator]();
    expect(await iterator.next()).toEqual({ value: events[1], done: false });
    expect(await iterator.next()).toEqual({ value: events[2], done: false });
    queue.end();
    expect(await iterator.next()).toEqual({ value: undefined, done: true });
  });

  it("delivers an event directly to a waiting consumer", async () => {
    const queue = new EventQueue(2);
    const iterator = queue[Symbol.asyncIterator]();
    const next = iterator.next();
    const event: ClientEvent = { type: "connecting", attempt: 7 };
    queue.push(event);
    expect(await next).toEqual({ value: event, done: false });
  });
});
