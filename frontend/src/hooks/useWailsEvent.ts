import { useEffect, useRef } from "react";
import { Events } from "@wailsio/runtime";

/** Subscribes to a Wails backend event for the lifetime of the component. */
export function useWailsEvent<T>(name: string, handler: (data: T) => void): void {
  const handlerRef = useRef(handler);
  handlerRef.current = handler;

  useEffect(() => {
    return Events.On(name, (event) => {
      handlerRef.current(event.data as T);
    });
  }, [name]);
}
