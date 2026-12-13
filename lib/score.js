// Hardline — turning findings into a score and an A–F grade. Pure.

const CREDIT = { pass: 1, warn: 0.5, fail: 0 };

export function score(findings) {
  const graded = findings.filter((f) => f.status in CREDIT);
  const total = graded.reduce((s, f) => s + f.weight, 0);
  const earned = graded.reduce((s, f) => s + f.weight * CREDIT[f.status], 0);
  let points = total ? Math.round((earned / total) * 100) : 0;
  // A broken certificate is a hard ceiling: browsers show a full-page warning.
  const certFail = findings.some((f) => f.id === 'certificate' && f.status === 'fail');
  if (certFail) points = Math.min(points, 39);
  return { score: points, grade: gradeFor(points), capped: certFail };
}

export function gradeFor(points) {
  if (points >= 90) return 'A';
  if (points >= 75) return 'B';
  if (points >= 60) return 'C';
  if (points >= 40) return 'D';
  return 'F';
}
