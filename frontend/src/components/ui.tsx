import type { ButtonHTMLAttributes, HTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TdHTMLAttributes, ThHTMLAttributes } from "react";
import { ChevronDown, ChevronLeft, ChevronRight, Loader2, Moon, Sun } from "lucide-react";
import { cn } from "../lib/utils";

export function Button({ className, variant = "default", size = "default", ...props }: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "default" | "outline" | "ghost" | "destructive";
  size?: "default" | "sm" | "icon";
}) {
  return <button className={cn("ui-button", `ui-button-${variant}`, `ui-button-${size}`, className)} {...props} />;
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn("ui-input", className)} {...props} />;
}

export function Select({ className, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <span className="ui-select-wrap">
      <select className={cn("ui-select", className)} {...props} />
      <ChevronDown aria-hidden="true" size={16} />
    </span>
  );
}

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("ui-card", className)} {...props} />;
}

export function CardHeader({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("ui-card-header", className)} {...props} />;
}

export function CardTitle({ className, ...props }: HTMLAttributes<HTMLHeadingElement>) {
  return <h2 className={cn("ui-card-title", className)} {...props} />;
}

export function CardDescription({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) {
  return <p className={cn("ui-card-description", className)} {...props} />;
}

export function CardContent({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("ui-card-content", className)} {...props} />;
}

export function Badge({ className, variant = "default", ...props }: HTMLAttributes<HTMLSpanElement> & {
  variant?: "default" | "success" | "warning" | "danger" | "secondary";
}) {
  return <span className={cn("ui-badge", `ui-badge-${variant}`, className)} {...props} />;
}

export function Alert({ className, variant = "default", ...props }: HTMLAttributes<HTMLDivElement> & {
  variant?: "default" | "warning" | "danger";
}) {
  return <div className={cn("ui-alert", `ui-alert-${variant}`, className)} {...props} />;
}

export function Separator({ className }: { className?: string }) {
  return <div className={cn("ui-separator", className)} role="separator" />;
}

export function Tooltip({ label, children }: { label: string; children: ReactNode }) {
  return (
    <span className="ui-tooltip">
      <span className="ui-tooltip-trigger" tabIndex={0} aria-label={label}>{children}</span>
      <span className="ui-tooltip-content" role="tooltip">{label}</span>
    </span>
  );
}

export function Table({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("ui-table-wrap", className)}><table className="ui-table">{children}</table></div>;
}

export function TableHeader({ children }: { children: ReactNode }) {
  return <thead>{children}</thead>;
}

export function TableBody({ children }: { children: ReactNode }) {
  return <tbody>{children}</tbody>;
}

export function TableRow({ className, ...props }: HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={className} {...props} />;
}

export function TableHead({ className, ...props }: ThHTMLAttributes<HTMLTableCellElement>) {
  return <th className={className} {...props} />;
}

export function TableCell({ className, ...props }: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={className} {...props} />;
}

export function ThemeToggle({ theme, onToggle }: { theme: "light" | "dark"; onToggle: () => void }) {
  return (
    <Button variant="outline" size="icon" aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`} onClick={onToggle}>
      {theme === "light" ? <Moon size={16} /> : <Sun size={16} />}
    </Button>
  );
}

export function Pagination({ page, pageCount, onPageChange }: { page: number; pageCount: number; onPageChange: (page: number) => void }) {
  if (pageCount <= 1) return null;
  return (
    <div className="pagination">
      <span className="muted small">Page {page} of {pageCount}</span>
      <div className="pagination-actions">
        <Button variant="outline" size="sm" disabled={page === 1} onClick={() => onPageChange(page - 1)}><ChevronLeft size={15} /> Previous</Button>
        <Button variant="outline" size="sm" disabled={page === pageCount} onClick={() => onPageChange(page + 1)}>Next <ChevronRight size={15} /></Button>
      </div>
    </div>
  );
}

export function LoadingState() {
  return <div className="loading-state"><Loader2 className="spin" size={20} /> Loading…</div>;
}
