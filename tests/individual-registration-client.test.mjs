// Flow contract: 1) a server-selected verified OIDC bootstrap client crosses real loopback HTTP; 2) dependent and proposed controller remain distinct from the submitting professional; 3) submit/poll retain one thread and exact route; 4) GW admission failures stop before polling. This transport proof does not establish employee/group authorization inside GW or complete controller activation.
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import test from 'node:test'
import {IndividualRegistrationClient} from '../dist/individual-registration-client.js'
import {REPOSITORY_SAFE_EXAMPLES as safe} from 'sos-data-utils-ts/repository-privacy'
import {encodeMultibaseSha3} from 'antifraud-data-utils-ts/encoding'

const route={tenantId:safe.tenantId,jurisdiction:'ES-MD',sector:'health-care'}
const issuerDid=`${safe.didWeb}:employee:synthetic-dentist`
const recipientDid=safe.didWeb
// This is an account transport issuer, not a DCR-enrolled controller actor.
const recipientAccountIssuer=`${safe.didWeb}:account:synthetic-recipient`
const subjectUuidBytes=Uint8Array.from(safe.resourceUuid.replaceAll('-','').match(/../gu),pair=>Number.parseInt(pair,16))
const registeredSubject={organizationId:safe.resourceUuid,publicCardAlias:`${safe.didWeb}:card:synthetic-dependent`,providerDid:recipientDid,canonicalSubjectIdentifier:`${recipientDid}:individual:multibase:${encodeMultibaseSha3(subjectUuidBytes,384)}`}
const claims={
 '@context':'org.schema',
 'Organization.identifier.value':safe.resourceUuid,
 'Organization.alternateName':'Dependent subject',
 'Organization.member.role':'ONESELF',
 'Organization.owner.email':safe.firstContactEmail,
 'Organization.owner.identifier.value':safe.demoOrganizationUuids.healthCare,
 'Service.category':'health-care',
}

async function serve(handler,run){
 let failure
 const server=createServer(async(request,response)=>{
  try{await handler(request,response)}catch(error){failure=error;response.writeHead(500);response.end()}
 })
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
 try{await run(`http://127.0.0.1:${server.address().port}`);assert.equal(failure,undefined)}
 finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve))}
}
async function read(request){const chunks=[];for await(const chunk of request)chunks.push(chunk);return JSON.parse(Buffer.concat(chunks).toString('utf8'))}
const options=(baseUrl,actor='creator')=>({baseUrl,bearerToken:actor==='recipient'?'synthetic-verified-recipient-token':'synthetic-verified-account-token',ctx:route,issuerDid:actor==='recipient'?recipientAccountIssuer:issuerDid,recipientDid,transportProfile:'oidc-bootstrap-json'})

test('preserves a dependent and separately proposed controller across real registration submit and polling',async()=>{
 const seen=[]
 const authoritative={body:{resourceType:'Bundle',type:'collection',data:registrationRows()}}
 await serve(async(request,response)=>{
  assert.equal(request.headers.authorization,'Bearer synthetic-verified-account-token')
  assert.equal(request.headers['content-type'],'application/json')
  const message=await read(request);seen.push({path:request.url,message})
  if(request.url.endsWith('/_transaction')){
   assert.equal(message.iss,issuerDid);assert.equal(message.aud,recipientDid)
   assert.deepEqual(message.body.data[0].resource.meta.claims,claims)
   assert.deepEqual(message.attachments,[{id:'synthetic-signed-evidence',media_type:'application/pdf',data:{base64:'c3ludGhldGlj'}}])
   assert.equal(Object.hasOwn(message.body,'attachments'),false)
   response.writeHead(202,{'Content-Type':'application/json'});response.end(JSON.stringify({thid:message.thid}));return
  }
  assert.equal(message.thid,seen[0].message.thid)
  response.writeHead(200,{'Content-Type':'application/json'});response.end(JSON.stringify(authoritative))
 },async baseUrl=>{
  const client=new IndividualRegistrationClient(options(baseUrl))
  const result=await client.registerIndividualOrganization({claims,attachments:[{id:'synthetic-signed-evidence',media_type:'application/pdf',data:{base64:'c3ludGhldGlj'}}]},{intervalMs:0,timeoutMs:5000})
  assert.deepEqual(result.registration.poll.body,authoritative)
  assert.equal(result.offerId,'synthetic-offer')
  assert.equal(Object.hasOwn(result,'controllerActorDid'),false)
  assert.equal(seen[0].path,`/${route.tenantId}/cds-ES-MD/v1/health-care/individual/org.schema/Organization/_transaction`)
  assert.equal(seen[1].path,`${seen[0].path}-response`)
 })
})

test('preserves GW rejection of an employee without dependant-creation authority instead of treating OIDC bootstrap as permission',async()=>{
 let requests=0
 await serve(async(request,response)=>{
  requests++;await read(request)
  response.writeHead(403,{'Content-Type':'application/json'})
  response.end(JSON.stringify({resourceType:'OperationOutcome',issue:[{severity:'error',code:'forbidden'}]}))
 },async baseUrl=>{
  const client=new IndividualRegistrationClient(options(baseUrl))
  await assert.rejects(client.registerIndividualOrganization({claims},{intervalMs:0,timeoutMs:5000}),error=>error.status===403)
  assert.equal(requests,1)
 })
})

test('confirms only the selected Offer and reads the actual separate RESPRSN assignment from GW',async()=>{
 let thread
 await serve(async(request,response)=>{
  assert.equal(request.headers.authorization,'Bearer synthetic-verified-recipient-token')
  const message=await read(request)
  assert.equal(message.iss,recipientAccountIssuer)
  if(request.url.endsWith('/_batch')){
   thread=message.thid
   assert.equal(message.body.data[0].resource.meta.claims['Order.acceptedOffer.identifier'],'synthetic-offer')
   response.writeHead(202,{'Content-Type':'application/json'});response.end('{}');return
  }
  assert.equal(message.thid,thread)
  response.writeHead(200,{'Content-Type':'application/json'})
  response.end(JSON.stringify({body:{resourceType:'Bundle',type:'collection',data:orderRows()}}))
 },async baseUrl=>{
  const result=await new IndividualRegistrationClient(options(baseUrl,'recipient')).confirmIndividualOrganizationOrder({offerId:'synthetic-offer',registeredSubject},{intervalMs:0,timeoutMs:5000})
  assert.equal(result.activationCode,'synthetic-opaque-activation')
  assert.equal(result.controllerAssignmentIdentifier,safe.demoOrganizationUuids.healthCare)
  assert.equal(Object.hasOwn(result,'controllerActorDid'),false)
 })
})

test('does not turn an activation code without an active RESPRSN assignment into controller authority',async()=>{
 for(const relationship of [undefined,'http://terminology.hl7.org/CodeSystem/v3-RoleCode|ONESELF']){
  await serve(async(request,response)=>{
   await read(request)
   if(request.url.endsWith('/_batch')){response.writeHead(202,{'Content-Type':'application/json'});response.end('{}');return}
   response.writeHead(200,{'Content-Type':'application/json'})
   response.end(JSON.stringify({body:{data:[
    {type:'Family-order-response-v1.0',resource:{resourceType:'Bundle',type:'document',entry:[],meta:{claims:{'org.schema.Order.acceptedOffer.identifier':'synthetic-offer','org.schema.IndividualProduct.serialNumber':'synthetic-opaque-activation'}}},response:{status:'200'}},
    ...(relationship?[{resource:{resourceType:'RelatedPerson',meta:{claims:{'org.hl7.fhir.api.RelatedPerson.identifier':'synthetic-assignment','org.hl7.fhir.api.RelatedPerson.relationship':relationship,'org.hl7.fhir.api.RelatedPerson.active':'true'}}},response:{status:'201'}}]:[]),
   ]}}))
  },async baseUrl=>{
   await assert.rejects(new IndividualRegistrationClient(options(baseUrl,'recipient')).confirmIndividualOrganizationOrder({offerId:'synthetic-offer',registeredSubject},{intervalMs:0,timeoutMs:5000}),/assignment_missing_or_ambiguous/)
  })
 }
})

// Binding fixtures mirror FamilyManager's Organization registration row and
// fresh Invoice-Bundle / replay Organization order row plus RelatedPerson.
// A server-confirmed canonical patient and public card alias are distinct.
function registrationRows(provider=recipientDid){return [{type:'Family-registration-offer-v1.0',resource:{resourceType:'Organization',id:registeredSubject.organizationId,meta:{claims:{'org.schema.Organization.did':registeredSubject.canonicalSubjectIdentifier,'org.schema.Organization.sameAs':registeredSubject.publicCardAlias,'org.schema.Offer.identifier':'synthetic-offer','org.schema.Offer.offeredBy':provider}}},response:{status:'201'}}]}
function orderRows({patient=registeredSubject.canonicalSubjectIdentifier,offer='synthetic-offer',replay=false}={}){return [
 {type:'Family-order-response-v1.0',resource:{resourceType:replay?'Organization':'Bundle',...(replay?{id:registeredSubject.organizationId}:{type:'document',entry:[]}),meta:{claims:{'org.schema.Order.acceptedOffer.identifier':offer,'org.schema.IndividualProduct.serialNumber':'synthetic-opaque-activation'}}},response:{status:replay?'200':'201'}},
 {type:'RelatedPerson',resource:{resourceType:'RelatedPerson',id:safe.demoOrganizationUuids.healthCare,meta:{claims:{'org.hl7.fhir.api.RelatedPerson.identifier':safe.demoOrganizationUuids.healthCare,...(patient?{'org.hl7.fhir.api.RelatedPerson.patient':patient}:{}),'org.hl7.fhir.api.RelatedPerson.relationship':'http://terminology.hl7.org/CodeSystem/v3-RoleCode|RESPRSN','org.hl7.fhir.api.RelatedPerson.active':'true'}}},response:{status:'201'}},
]}
async function withGatewayRows(rows,run,{issuer=recipientDid,actor='creator'}={}){
 await serve(async(request,response)=>{
  const message=await read(request)
  if(request.url.endsWith('/_transaction')||request.url.endsWith('/_batch')){response.writeHead(202,{'Content-Type':'application/json'});response.end('{}');return}
  response.writeHead(200,{'Content-Type':'application/json'})
  response.end(JSON.stringify({iss:issuer,aud:actor==='recipient'?recipientAccountIssuer:issuerDid,thid:message.thid,body:{resourceType:'Bundle',type:'collection',data:rows}}))
 },async baseUrl=>run(new IndividualRegistrationClient(options(baseUrl,actor))))
}
const quick={intervalMs:0,timeoutMs:5000}

test('handles creation and personal retries without replaying an already completed Order', async () => {
 const contact = { contactKind: 'email', contact: safe.firstContactEmail }
 for (const registrationStatus of ['new_created', 'resume_required', 'already_exists']) {
  const rows = registrationRows()
  rows[0].response.status = registrationStatus === 'new_created' ? '201' : '200'
  rows[0].resource.meta.claims['org.schema.FamilyRegistration.status'] = registrationStatus
  await withGatewayRows(rows, async client => {
   const result = await client.registerPersonalOrganization({ claims, verifiedContact: contact }, quick)
   assert.deepEqual(result.identity, registeredSubject)
   assert.equal(result.orderConfirmationRequired, registrationStatus !== 'already_exists')
  }, { actor: 'recipient' })
 }
})

test('reuses an existing Organization only when the receipt binds the same contact and subject alias', async () => {
 const contact = { contactKind: 'email', contact: safe.firstContactEmail }
 const proposed = { ...claims, 'Organization.identifier.value': safe.demoOrganizationUuids.healthCare }
 const rows = registrationRows()
 rows[0].response.status = '200'
 Object.assign(rows[0].resource.meta.claims, {
  'org.schema.FamilyRegistration.status': 'already_exists',
  'org.schema.Organization.owner.email': contact.contact,
  'org.schema.Organization.alternateName': claims['Organization.alternateName'],
 })
 await withGatewayRows(rows, async client => {
  const result = await client.registerPersonalOrganization({ claims: proposed, verifiedContact: contact }, quick)
  assert.deepEqual(result.identity, registeredSubject)
  assert.equal(result.orderConfirmationRequired, false)
  await assert.rejects(client.registerPersonalOrganization({
   claims: { ...proposed, 'Organization.alternateName': 'Different subject' }, verifiedContact: contact,
  }, quick), /personal_registration_replay_binding_invalid/u)
  await assert.rejects(client.registerPersonalOrganization({
   claims: { ...proposed, 'Organization.owner.email': safe.individualEmail },
   verifiedContact: { contactKind: 'email', contact: safe.individualEmail },
  }, quick), /personal_registration_replay_binding_invalid/u)
 }, { actor: 'recipient' })
})

test('preserves GW Organization id, public card alias and provider as separate registration fields',async()=>{
 await withGatewayRows(registrationRows(),async client=>{
  const result=await client.registerIndividualOrganization({claims},quick)
  assert.deepEqual(result.identity,registeredSubject)
  assert.equal(Object.hasOwn(result.identity,'controllerActorDid'),false)
 })
})

test('rejects a missing Organization identity, foreign provider or unrelated Offer row',async()=>{
 const missing=registrationRows();delete missing[0].resource.id
 const unrelated=registrationRows();delete unrelated[0].resource.meta.claims['org.schema.Offer.identifier'];unrelated.push({type:'Offer-search-response-v1.0',resource:{meta:{claims:{'org.schema.Offer.identifier':'synthetic-offer'}}},response:{status:'200'}})
 for(const rows of [missing,registrationRows(`${safe.didWeb}:foreign-provider`),unrelated]){
  await withGatewayRows(rows,async client=>assert.rejects(client.registerIndividualOrganization({claims},quick),/binding|identity|offer/))
 }
})

test('accepts actual fresh and replay order shapes without equating public alias with canonical patient',async()=>{
 assert.notEqual(registeredSubject.publicCardAlias,registeredSubject.canonicalSubjectIdentifier)
 for(const replay of [false,true])await withGatewayRows(orderRows({replay}),async client=>{
  const result=await client.confirmIndividualOrganizationOrder({offerId:'synthetic-offer',registeredSubject},quick)
  assert.equal(result.canonicalSubjectIdentifier,registeredSubject.canonicalSubjectIdentifier)
  assert.equal(result.controllerAssignmentIdentifier,safe.demoOrganizationUuids.healthCare)
 },{actor:'recipient'})
})

test('rejects missing or foreign patient, a different accepted Offer and a foreign response issuer',async()=>{
 for(const rows of [orderRows({patient:''}),orderRows({patient:`${safe.didWeb}:individual:foreign-subject`}),orderRows({offer:'synthetic-other-offer'})]){
  await withGatewayRows(rows,async client=>assert.rejects(client.confirmIndividualOrganizationOrder({offerId:'synthetic-offer',registeredSubject},quick),/binding|subject|offer/),{actor:'recipient'})
 }
 await withGatewayRows(orderRows(),async client=>assert.rejects(client.confirmIndividualOrganizationOrder({offerId:'synthetic-offer',registeredSubject},quick),/binding|issuer/),{issuer:`${safe.didWeb}:foreign-provider`,actor:'recipient'})
})

test('cannot confirm the recipient invitation with the original professional creator bearer',async()=>{
 let requests=0
 await serve(async(request,response)=>{
  requests++;assert.equal(request.headers.authorization,'Bearer synthetic-verified-account-token');await read(request)
  response.writeHead(403,{'Content-Type':'application/json'});response.end(JSON.stringify({resourceType:'OperationOutcome',issue:[{severity:'error',code:'forbidden'}]}))
 },async baseUrl=>{
  await assert.rejects(new IndividualRegistrationClient(options(baseUrl)).confirmIndividualOrganizationOrder({offerId:'synthetic-offer',registeredSubject},quick),error=>error.status===403)
  assert.equal(requests,1)
 })
})

test('quotes and confirms member seats using the registered wallet with the exact gateway routes and Stripe Session', async () => {
 const offerId = 'urn:cds:ES-MD:v1:health-care:product:org.schema:Offer:synthetic'
 const sessionId = 'cs_test_member_seats'
 const checkoutUrl = 'https://checkout.stripe.com/c/pay/cs_test_member_seats'
 const quoteClaims = {
  'org.schema.Offer.identifier': offerId,
  'org.schema.Offer.eligibleQuantity.value': 2,
  'org.schema.Offer.price': '0.00',
  'org.schema.Offer.priceCurrency': 'EUR',
  'org.schema.Offer.acceptedPaymentMethod': 'Stripe',
  'org.schema.Offer.checkoutPageURLTemplate': checkoutUrl,
 }
 const orderClaims = {
  'org.schema.Order.acceptedOffer.identifier': offerId,
  'org.schema.Order.paymentMethod': 'Stripe',
  'org.schema.Order.partOfInvoice': sessionId,
 }
 const paths = []
 let thread
 let quoteDestination = checkoutUrl
 let confirmedSession = sessionId
 await serve(async (request, response) => {
  assert.equal(request.headers['content-type'], 'application/x-www-form-urlencoded')
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  const message = JSON.parse(new URLSearchParams(Buffer.concat(chunks).toString()).get('request'))
  paths.push(request.url)
  assert.equal(message.client_id, 'registered-wallet-client')
  if (!request.url.endsWith('-response')) {
   thread = message.thid
   const values = message.body.data[0].resource.meta.claims
   if (request.url.endsWith('Offer/_create')) {
    assert.equal(values['Organization.identifier.value'], safe.resourceUuid)
    assert.equal(values['Offer.eligibleQuantity.value'], 2)
   } else {
    assert.equal(values['Order.acceptedOffer.identifier'], offerId)
    assert.equal(values['Order.paymentMethod'], 'Stripe')
    assert.equal(values['Order.partOfInvoice'], sessionId)
   }
   response.writeHead(202, { 'Content-Type': 'application/json' })
   response.end('{}')
   return
  }
  assert.equal(message.thid, thread)
  const quoting = request.url.endsWith('Offer/_create-response')
  const row = quoting ? {
   type: 'Individual-license-offer-v1.0',
   resource: { meta: { claims: { ...quoteClaims, 'org.schema.Offer.checkoutPageURLTemplate': quoteDestination } } },
   response: { status: '201' },
  } : {
   type: 'Family-order-response-v1.0',
   resource: {
    resourceType: 'Bundle',
    entry: [{ resource: { resourceType: 'Invoice' } }],
    meta: { claims: { ...orderClaims, 'org.schema.Order.partOfInvoice': confirmedSession } },
   },
   response: { status: '201' },
  }
  const reply = { iss: recipientDid, aud: issuerDid, thid: thread, body: { data: [row] } }
  response.writeHead(200, { 'Content-Type': 'application/x-www-form-urlencoded' })
  response.end(new URLSearchParams({ response: JSON.stringify(reply) }).toString())
 }, async baseUrl => {
  const client = new IndividualRegistrationClient({
   ...options(baseUrl),
   transportProfile: 'registered-didcomm-encrypted',
   clientId: 'registered-wallet-client',
   secureTransportAdapter: {
    gatewayDid: recipientDid,
    pack: async message => JSON.stringify(message),
    unpackVerified: async result => JSON.parse(result),
   },
  })
  const quote = await client.requestIndividualMemberSeatOffer({ organizationId: safe.resourceUuid, quantity: 2 }, quick)
  assert.equal(quote.offerId, offerId)
  assert.equal(quote.checkoutUrl, checkoutUrl)
  assert.equal(quote.quantity, 2)
  const order = await client.confirmIndividualMemberSeatOrder({ offerId, checkoutSessionId: sessionId }, quick)
  assert.equal(order.offerId, offerId)
  assert.equal(order.receipt.claims['org.schema.Order.partOfInvoice'], sessionId)
  const prefix = `/${route.tenantId}/cds-ES-MD/v1/health-care/individual/org.schema`
  assert.deepEqual(paths, [
   `${prefix}/Offer/_create`, `${prefix}/Offer/_create-response`,
   `${prefix}/Order/_batch`, `${prefix}/Order/_batch-response`,
  ])
  quoteDestination = 'https://checkout.stripe.com.example.test/pay'
  await assert.rejects(client.requestIndividualMemberSeatOffer({ organizationId: safe.resourceUuid, quantity: 2 }, quick), /member_seat_offer_invalid/)
  confirmedSession = 'cs_test_different_session'
  await assert.rejects(client.confirmIndividualMemberSeatOrder({ offerId, checkoutSessionId: sessionId }, quick), /member_seat_order_invalid/)
 })
})

test('does not send member-seat mutations over OIDC bootstrap transport', async () => {
 let requests = 0
 const client = new IndividualRegistrationClient({
  ...options('https://gateway.example.test'),
  fetchImpl: async () => { requests++; throw new Error('unexpected network request') },
 })
 await assert.rejects(client.requestIndividualMemberSeatOffer({ organizationId: safe.resourceUuid, quantity: 2 }), /member_seat_registered_transport_required/)
 await assert.rejects(client.confirmIndividualMemberSeatOrder({ offerId: 'synthetic', checkoutSessionId: 'cs_test_member_seats' }), /member_seat_registered_transport_required/)
 assert.equal(requests, 0)
})

test('saves a cardless Personal draft and binds the acknowledgement to its Organization, provider and contact', async () => {
 const verifiedContact = { contactKind: 'email', contact: safe.firstContactEmail }
 const draft = { ...claims }
 delete draft['Organization.alternateName']
 function draftRows({ provider = recipientDid, id = safe.resourceUuid, contact = verifiedContact.contact, state = 'draft_saved', status = '201' } = {}) {
  const rows = registrationRows(provider)
  const [row] = rows
  row.resource.id = id
  row.response.status = status
  delete row.resource.meta.claims['org.schema.Organization.sameAs']
  Object.assign(row.resource.meta.claims, {
   'org.schema.FamilyRegistration.status': state,
   'org.schema.Organization.owner.email': contact,
  })
  return rows
 }
 for (const status of ['201', '200']) {
  await withGatewayRows(draftRows({ status }), async client => {
   const result = await client.savePersonalOrganizationDraft({ claims: draft, verifiedContact }, quick)
   assert.deepEqual(result, { organizationId: safe.resourceUuid, status: 'draft_saved' })
  }, { actor: 'recipient' })
 }
 for (const override of [
  { id: safe.demoOrganizationUuids.healthCare },
  { provider: `${safe.didWeb}:foreign-provider` },
  { contact: safe.individualEmail },
  { state: 'new_created' },
 ]) {
  await withGatewayRows(draftRows(override), async client => {
   await assert.rejects(client.savePersonalOrganizationDraft({ claims: draft, verifiedContact }, quick),
    /personal_registration_draft_receipt_invalid/u)
  }, { actor: 'recipient' })
 }
})
