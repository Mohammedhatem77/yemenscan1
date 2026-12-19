/**
 * Concise ISAE validation gate catalog for Analysis Results UI rendering.
 */

export const VALIDATION_GATES_CATALOG: ReadonlyArray<{
  gate_id: string;
  title: string;
  severity: 'blocking' | 'warning';
}> = [
  { gate_id: 'VG-01', title: 'Schema & Contract Integrity', severity: 'blocking' },
  { gate_id: 'VG-02', title: 'Ownership & Scope Isolation', severity: 'blocking' },
  { gate_id: 'VG-03', title: 'Relational Attribution Parity', severity: 'blocking' },
  { gate_id: 'VG-04', title: 'Evidence Grounding', severity: 'blocking' },
  { gate_id: 'VG-05', title: 'Missing CVSS Non-Coercion', severity: 'blocking' },
  { gate_id: 'VG-06', title: 'Authoritative Reference Fidelity', severity: 'blocking' },
  { gate_id: 'VG-07', title: 'Governed Knowledge Policy', severity: 'blocking' },
  { gate_id: 'VG-08', title: 'Trust Tier Separation', severity: 'blocking' },
  { gate_id: 'VG-09', title: 'Obligation & Synthesis Coverage', severity: 'blocking' },
  { gate_id: 'VG-10', title: 'Computed Statistics Integrity', severity: 'blocking' },
  { gate_id: 'VG-11', title: 'Calibration & No Fabrication', severity: 'warning' },
  { gate_id: 'VG-12', title: 'Correlation Inference Bounds', severity: 'blocking' },
  { gate_id: 'VG-13', title: 'Evidence Sufficiency & Truncation', severity: 'blocking' },
  { gate_id: 'VG-14', title: 'Limitations & Divergence Disclosure', severity: 'warning' },
  { gate_id: 'VG-15', title: 'Post-Validation Redaction & Safety', severity: 'blocking' },
];
