import type { ReactNode } from "react";
import { Alert, LoadingState } from "./ui";

interface Props<T> {
  query: { data?: T; error: Error | null; isPending: boolean };
  children: (data: T) => ReactNode;
}

// Renders loading and error states, then the content once data is available.
export function QueryState<T>({ query, children }: Props<T>) {
  if (query.error) return <Alert variant="danger">{query.error.message}</Alert>;
  if (query.isPending || query.data === undefined) return <LoadingState />;
  return <>{children(query.data)}</>;
}
