// Flow contract: the assigned clinician receives the typed benefit view selected by the trusted payer resolver.
import {
  createPayerCoverageEligibilityClient,
  RegisteredEmployeeClinicalCareClient,
  type RegisteredEmployeeClinicalCareInput,
} from '../../dist/index.js'

declare const clinical: RegisteredEmployeeClinicalCareClient
declare const input: RegisteredEmployeeClinicalCareInput

const payer = createPayerCoverageEligibilityClient({
  endpoint: 'https://payer.example.test/eligibility',
  insurerReference: 'Organization/payer',
  projectBenefits: () => ({deductibleRemainingMinor: 100}),
})
const result = await clinical.queryEmergencyCoverageEligibility(input, {taskReference: 'Task/triage'}, async binding => ({
  subjectReference: binding.subjectReference,
  payer,
  claims: {},
  bearerToken: 'example',
  async isCurrent() { return true },
}))
if (result.status === 'answered' && result.benefits?.status === 'available') {
  const remaining: number = result.benefits.value.deductibleRemainingMinor
  void remaining
}
