interface Option<V extends string> {
  value: V;
  label: string;
}

interface Props<V extends string> {
  options: Option<V>[];
  value: V;
  onChange: (v: V) => void;
}

export function Segmented<V extends string>({ options, value, onChange }: Props<V>) {
  return (
    <div className="seg" role="group">
      {options.map((o) => (
        <button key={o.value} type="button" className={o.value === value ? "on" : ""} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}
