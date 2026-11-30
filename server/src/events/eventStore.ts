export interface RecordedEvent {
  eventId: string;
  keyId: string;
  receivedAt: number;
  payload: unknown;
}

export interface EventStore {
  record(event: RecordedEvent): void;
}

export class InMemoryEventStore implements EventStore {
  private readonly events: RecordedEvent[] = [];

  record(event: RecordedEvent): void {
    this.events.push(event);
  }

  all(): readonly RecordedEvent[] {
    return this.events;
  }
}
