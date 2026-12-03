// Builders for the review structure the action parses, shared by every provider's fixtures.

export function issue(overrides = {}) {
  return {
    file: 'src/app.js',
    line: 1,
    severity: 'high',
    title: 'Null dereference',
    detail: 'user may be undefined when the lookup misses.',
    suggestion: 'Guard the lookup result before use.',
    tags: ['bug'],
    ...overrides,
  }
}

export function review(overrides = {}) {
  return { summary: 'Looks reasonable overall.', overall_risk: 'low', issues: [], ...overrides }
}
