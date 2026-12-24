import type { ButtonHTMLAttributes, ReactNode } from "react";
import s from "./ds.module.css";

export function Button({
  variant = "default",
  icon,
  children,
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "default" | "primary" | "danger" | "ghost"; icon?: ReactNode }) {
  const v = { default: "", primary: s.btnPrimary, danger: s.btnDanger, ghost: s.btnGhost }[variant];
  return (
    <button type="button" className={[s.btn, v, className ?? ""].join(" ")} {...rest}>
      {icon}
      {children}
    </button>
  );
}
