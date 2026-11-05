export type EventListener<T> = (value: T) => void;

export class EventBus<T> {
  private readonly listeners = new Set<EventListener<T>>();

  subscribe(listener: EventListener<T>): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  publish(value: T): void {
    for (const listener of this.listeners) {
      try {
        listener(value);
      } catch {
        continue;
      }
    }
  }

  get subscriberCount(): number {
    return this.listeners.size;
  }
}
