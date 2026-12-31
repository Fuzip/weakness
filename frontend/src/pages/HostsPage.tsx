import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Server, Trash2 } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { deleteHost, fetchHosts, saveHost, useScanStatus, type Host, type HostInput } from "../api";
import { Alert, Button, Input, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui";
import { QueryState } from "../components/QueryState";

const empty: HostInput = { name: "", endpoint: "", ca_pem: "", cert_pem: "", key_pem: "" };

export function HostsPage() {
  const qc = useQueryClient();
  const hosts = useQuery({ queryKey: ["hosts"], queryFn: fetchHosts });
  const status = useScanStatus();
  const liveHostStatus = new Map((status.data?.hosts ?? []).map((host) => [host.name, host] as const));
  const [editing, setEditing] = useState<Host | null>(null);
  const [deleting, setDeleting] = useState<Host | null>(null);
  const [form, setForm] = useState<HostInput>(empty);
  const [fileError, setFileError] = useState("");
  const formRef = useRef<HTMLFormElement>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const deleteDialogRef = useRef<HTMLDialogElement>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["hosts"] });
    void qc.invalidateQueries({ queryKey: ["status"] });
  };
  const save = useMutation({
    mutationFn: () => saveHost(form, editing?.id),
    onSuccess: () => { formRef.current?.reset(); dialogRef.current?.close(); setEditing(null); setForm(empty); refresh(); },
  });
  const remove = useMutation({
    mutationFn: deleteHost,
    onSuccess: () => { deleteDialogRef.current?.close(); setDeleting(null); refresh(); },
  });
  const confirmDelete = (host: Host) => {
    setDeleting(host);
    remove.reset();
    deleteDialogRef.current?.showModal();
  };
  const cancelDelete = () => {
    deleteDialogRef.current?.close();
    setDeleting(null);
    remove.reset();
  };
  const add = () => {
    formRef.current?.reset();
    setEditing(null);
    setForm(empty);
    setFileError("");
    save.reset();
    dialogRef.current?.showModal();
  };
  const edit = (host: Host) => {
    formRef.current?.reset();
    setEditing(host);
    setForm({ ...empty, name: host.name, endpoint: host.endpoint });
    setFileError("");
    save.reset();
    dialogRef.current?.showModal();
  };
  const cancel = () => { dialogRef.current?.close(); formRef.current?.reset(); setEditing(null); setForm(empty); setFileError(""); save.reset(); };
  const file = async (field: "ca_pem" | "cert_pem" | "key_pem", selected?: File) => {
    try {
      const contents = selected ? await selected.text() : "";
      setForm((current) => ({ ...current, [field]: contents }));
      setFileError("");
    } catch {
      setFileError("Could not read the selected file.");
    }
  };
  const submit = (event: FormEvent) => { event.preventDefault(); save.mutate(); };

  return <>
    <div className="page-heading hosts-heading"><div><h1 className="page-title"><Server size={24} />Hosts</h1><p>Manage Docker endpoints and TLS client certificates.</p></div><Button onClick={add}><Plus size={16} aria-hidden="true" />Add host</Button></div>
    <QueryState query={hosts}>{(items) => items.length ? <Table>
      <TableHeader><TableRow><TableHead>Name</TableHead><TableHead>Endpoint</TableHead><TableHead>Docker version</TableHead><TableHead>TLS</TableHead><TableHead>Actions</TableHead></TableRow></TableHeader>
      <TableBody>{items.map((host) => {
        const live = liveHostStatus.get(host.name);
        const pingLabel = live ? (live.accessible ? "Host accessible" : "Host inaccessible") : status.isPending ? "Checking host accessibility" : "Host status unavailable";
        const pingClass = live ? (live.accessible ? "host-status-ok" : "host-status-error") : "";
        return <TableRow key={host.id}><TableCell><span className="host-summary-main"><span className={`host-status-dot ${pingClass}`} aria-label={pingLabel} title={pingLabel} /><span>{host.name}</span></span></TableCell><TableCell><code>{host.endpoint}</code></TableCell><TableCell>{live?.docker_version ?? (status.isPending ? "Checking..." : "Unknown")}</TableCell><TableCell>{host.has_tls ? "Configured" : "None"}</TableCell><TableCell><div className="host-actions"><Button type="button" size="icon" variant="outline" aria-label={`Edit ${host.name}`} title={`Edit ${host.name}`} onClick={() => edit(host)}><Pencil size={15} aria-hidden="true" /></Button><Button type="button" size="icon" variant="destructive" aria-label={`Delete ${host.name}`} title={`Delete ${host.name}`} disabled={remove.isPending} onClick={() => confirmDelete(host)}><Trash2 size={15} aria-hidden="true" /></Button></div></TableCell></TableRow>;
      })}</TableBody>
    </Table> : <p className="muted">No hosts configured.</p>}</QueryState>
    <dialog ref={dialogRef} className="host-dialog" aria-labelledby="host-dialog-title">
      <h2 id="host-dialog-title">{editing ? `Edit ${editing.name}` : "Add a host"}</h2>
      <form ref={formRef} className="host-form" onSubmit={submit} key={editing?.id ?? "new"}>
        <label>Name<Input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
        <label>Docker endpoint<Input required placeholder="tcp://docker.example.com:2376" value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} /></label>
        <p className="muted small">Use tcp:// or https:// with mutual TLS, or unix:///var/run/docker.sock for a local socket. {editing?.has_tls && "Leave all certificate files empty to keep the current TLS credentials."}</p>
        <label>CA certificate (ca.pem)<Input type="file" accept=".pem,.crt,.cer" onChange={(e) => void file("ca_pem", e.target.files?.[0])} /></label>
        <label>Client certificate (cert.pem)<Input type="file" accept=".pem,.crt,.cer" onChange={(e) => void file("cert_pem", e.target.files?.[0])} /></label>
        <label>Client private key (key.pem)<Input type="file" accept=".pem,.key" onChange={(e) => void file("key_pem", e.target.files?.[0])} /></label>
        <p className="muted small">For TLS, upload all three files together. Private keys cannot be downloaded from the interface.</p>
        {(fileError || save.isError) && <Alert variant="danger">{fileError || save.error?.message}</Alert>}
        <div className="host-actions host-dialog-actions"><Button type="button" variant="outline" onClick={cancel}>Cancel</Button><Button type="submit" disabled={save.isPending || !!fileError}>{editing ? "Save changes" : "Add host"}</Button></div>
      </form>
    </dialog>
    <dialog ref={deleteDialogRef} className="host-dialog" aria-labelledby="delete-host-title">
      <h2 id="delete-host-title">Delete host?</h2>
      <p>Are you sure you want to delete “{deleting?.name}”?</p>
      {remove.isError && <Alert variant="danger">{remove.error.message}</Alert>}
      <div className="host-actions host-dialog-actions"><Button type="button" variant="outline" disabled={remove.isPending} onClick={cancelDelete}>Cancel</Button><Button type="button" variant="destructive" disabled={remove.isPending} onClick={() => { if (deleting) remove.mutate(deleting.id); }}>Delete host</Button></div>
    </dialog>
  </>;
}
