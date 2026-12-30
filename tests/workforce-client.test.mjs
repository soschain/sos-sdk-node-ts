// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// A registered controller submits tenant-bound calls with correlated receipts.
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {generateKeyPairSync} from 'node:crypto'
import test from 'node:test'
import {WorkforceClient} from '../dist/workforce-client.js'
import {createEmployeeActivationGrant} from '../dist/employee-activation-grant.js'
import {buildOrganizationEmployeeDidWeb} from 'antifraud-data-utils-ts/organization-identity'
import {SchemaOrgPersonClaim as Person,SchemaOrgIndividualProductClaim as Product} from 'antifraud-data-utils-ts/schema-org-claims'
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles'
import {MultichannelPermissionRoleClaims} from 'sos-data-utils-ts/multichannel-permission-forms'
import {Isco08Occupations} from 'antifraud-data-utils-ts'
import {GatewayRequestEntryTypes,GatewayResponseEntryTypes} from 'sos-data-utils-ts/gateway-response-contract'
import {REPOSITORY_SAFE_EXAMPLES as safe} from 'sos-data-utils-ts/repository-privacy'
import {
 buildDepartmentDirectoryResource,buildPlaceDirectoryResource,normalizeDirectoryFlatClaimsResource,
} from 'sos-data-utils-ts/place-service-directory'

const ctx={tenantId:safe.tenantId,jurisdiction:'ES-MD',sector:'health-care'}
const gatewayDid=safe.didWeb,providerDid=`${gatewayDid}:${ctx.tenantId}:cds-es-md:v1:${ctx.sector}`
const tenantIssuer=`urn:example:organization:${safe.tenantId}`
const controllerDid=`${providerDid}:controller`,role=HealthcareActorRoles.Dentist
const phone={contactKind:'phone',contact:safe.phoneE164},email={contactKind:'email',contact:safe.individualEmail}
// The tenant signs Worker responses, while Device's envelope issuer is the host.
const adapter={gatewayDid:providerDid,pack:async message=>JSON.stringify(message),unpackVerified:async packed=>JSON.parse(packed)}
const options=baseUrl=>({baseUrl,ctx,providerDid,tenantIssuer,gatewayDid:providerDid,dcrResponseIssuer:gatewayDid,issuerDid:controllerDid,
 bearerToken:'synthetic-verified-controller-token',clientId:'registered-controller-client',transportProfile:'registered-didcomm-encrypted',secureTransportAdapter:adapter})
const employeeDid=(contact,selectedRole=role)=>buildOrganizationEmployeeDidWeb({...contact,organizationDidWeb:providerDid,role:selectedRole})
const contactClaims=(contact,selectedRole=role)=>({[contact.contactKind==='phone'?Person.Telephone:Person.Email]:contact.contact,[Person.HasOccupation]:selectedRole})
const envelope=(message,iss,rows)=>({iss,aud:message.iss,thid:message.thid,body:{data:rows}})
const employeeRow=(contact,selectedRole=role)=>({type:'Employee-form-v1.0',response:{status:'201'},resource:{id:safe.resourceUuid,type:'Person',
 meta:{claims:{...contactClaims(contact,selectedRole),[Person.Identifier]:employeeDid(contact,selectedRole),[Person.SameAs]:employeeDid(contact,selectedRole)}},
 contained:[{id:safe.demoOrganizationUuids.healthCare,type:'Occupation',meta:{claims:{[Person.HasOccupation]:selectedRole}}}]}})
const licenseRow=(contact,selectedRole=role)=>({type:GatewayResponseEntryTypes.LicenseIssued,response:{status:'201'},meta:{subjectId:safe.resourceUuid,
 subjectDid:employeeDid(contact,selectedRole),licenseId:'synthetic-seat',maxDevices:1},resource:{resourceType:'OperationOutcome',
 meta:{claims:{...contactClaims(contact,selectedRole),[Product.SerialNumber]:'synthetic-activation-code'}}}})
const {publicKey:actorPublicKey}=generateKeyPairSync('ec',{namedCurve:'secp384r1'})
const actorSigningJwk={...actorPublicKey.export({format:'jwk'}),alg:'ES384',kid:'synthetic-actor-signing',use:'sig'}
async function serve(handler,run){
 let failure
 const server=createServer(async(req,res)=>{try{const bytes=[];for await(const chunk of req)bytes.push(chunk)
  const encoded=Buffer.concat(bytes).toString('utf8');const message=JSON.parse(new URLSearchParams(encoded).get('request'))
  await handler(req,res,message)}catch(error){failure=error;res.writeHead(500);res.end()}})
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve))
 try{await run(`http://127.0.0.1:${server.address().port}`);assert.equal(failure,undefined)}
 finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve))}
}
function reply(res,message){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({response:JSON.stringify(message)}))}

test('publishes a Place and its department through the registered controller routes',async()=>{
 const place=buildPlaceDirectoryResource({id:safe.resourceUuid,organizationIdentifier:providerDid,
  name:'Synthetic collection site',address:{addressCountry:'ES',addressRegion:ctx.jurisdiction,postalCode:'28001'},
  position:{latitude:40,longitude:-3}})
 const department=buildDepartmentDirectoryResource({id:safe.demoOrganizationUuids.healthCare,
  legalOrganizationIdentifier:providerDid,name:'Synthetic collection department',placeIdentifiers:[place.id]})
 const operationId='directory-'+safe.resourceUuid
 let requested=0
 for(const [method,target,wrongType] of [
  ['publishDirectoryLocation',place,department],['publishDirectoryDepartment',department,place],
 ]){
  const path=`/${ctx.tenantId}/cds-${ctx.jurisdiction}/v1/${ctx.sector}/organization/org.schema/${target.resourceType}/_batch`
  const resource=normalizeDirectoryFlatClaimsResource(target)
  await serve(async(req,res,message)=>{
   assert.equal(message.iss,controllerDid)
   assert.equal(message.client_id,'registered-controller-client')
   assert.equal(message.thid,operationId)
   if(req.url===path){
    requested++
    assert.deepEqual(message.body.data[0].request,{method:'PUT',url:`${resource.resourceType}/${resource.id}`})
    assert.deepEqual(message.body.data[0].resource,resource)
    res.writeHead(202);res.end('{}');return
   }
   assert.equal(req.url,`${path}-response`)
   reply(res,envelope(message,providerDid,[{response:{status:'200'},resource}]))
  },async baseUrl=>{
   const client=new WorkforceClient(options(baseUrl))
   assert.deepEqual(await client[method]({resource:target,operationId}),{resourceId:target.id})
   await assert.rejects(client[method]({resource:wrongType,operationId}),TypeError)
  })
 }
 assert.equal(requested,2)
})

for(const [method,action] of [['publishOfferingCatalogue','_publish'],['publishIndividualOffering','_upsert']])test(`publishes unchanged JSON:API data to ${action} through registered controller custody`,async()=>{
 const document={jsonapi:{version:'1.1'},data:[{type:'Product',id:'example-tracker'}]}
 const operationId='catalog-publish-'+safe.resourceUuid
 const path=`/${ctx.tenantId}/cds-${ctx.jurisdiction}/v1/${ctx.sector}/organization/org.schema/Catalog/${action}`
 let receiptTotal=1
 await serve(async(req,res,message)=>{
  assert.equal(message.thid,operationId)
  assert.equal(message.iss,controllerDid)
  assert.equal(message.aud,providerDid)
  assert.equal(message.client_id,'registered-controller-client')
  if(req.url===path){assert.deepEqual(message.body,document);res.writeHead(202);res.end('{}');return}
  assert.equal(req.url,`${path}-response`)
  reply(res,{iss:providerDid,aud:controllerDid,thid:operationId,type:'org.schema.catalog-publication',body:{total:receiptTotal}})
 },async baseUrl=>{
  const client=new WorkforceClient(options(baseUrl))
  assert.deepEqual(await client[method]({document,operationId},{intervalMs:0}),{total:1})
  receiptTotal=0
  await assert.rejects(client[method]({document,operationId},{intervalMs:0}),error=>
   error.status===502&&error.body.error==='catalog_offering_publication_receipt_invalid')
 })
})

test('rejects batches in the single-offering method before contacting the gateway',async()=>{
 const entry={type:'Product',id:'tracker'}
 const operationId='individual-offering-'+safe.resourceUuid
 const path=`/${ctx.tenantId}/cds-${ctx.jurisdiction}/v1/${ctx.sector}/organization/org.schema/Catalog/_upsert`
 let submissions=0
 await serve(async(req,res,message)=>{
  if(req.url===path){
   submissions+=1
   res.writeHead(202);res.end('{}');return
  }
  assert.equal(req.url,`${path}-response`)
  reply(res,{iss:providerDid,aud:controllerDid,thid:operationId,type:'org.schema.catalog-publication',body:{total:1}})
 },async baseUrl=>{
  const client=new WorkforceClient(options(baseUrl))
  const publish=data=>client.publishIndividualOffering({document:{data},operationId},{intervalMs:0})
  await assert.rejects(publish([entry,{...entry,id:'second-tracker'}]),/catalog_offering_document_invalid/)
  await assert.rejects(publish([]),/catalog_offering_document_invalid/)
  await assert.rejects(publish(null),/catalog_offering_document_invalid/)
  assert.equal(submissions,0)
  assert.deepEqual(await publish(entry),{total:1})
  assert.equal(submissions,1)
 })
})

test('submits a reviewed offering batch once and requires a receipt covering every entry',async()=>{
 const document={jsonapi:{version:'1.1'},data:[{type:'Product',id:'tracker'},{type:'Product',id:'collar'}]}
 const operationId='catalog-batch-'+safe.resourceUuid
 const path=`/${ctx.tenantId}/cds-${ctx.jurisdiction}/v1/${ctx.sector}/organization/org.schema/Catalog/_upsert`
 let receiptTotal=2
 await serve(async(req,res,message)=>{
  assert.equal(message.thid,operationId)
  if(req.url===path){assert.deepEqual(message.body,document);res.writeHead(202);res.end('{}');return}
  assert.equal(req.url,`${path}-response`)
  reply(res,{iss:providerDid,aud:controllerDid,thid:operationId,type:'org.schema.catalog-publication',body:{total:receiptTotal}})
 },async baseUrl=>{
  const client=new WorkforceClient(options(baseUrl))
  assert.deepEqual(await client.publishOfferingBatch({document,operationId},{intervalMs:0}),{total:2})
  await assert.rejects(client.publishOfferingBatch({document:{data:[document.data[0],{type:'Service',id:'support'}]},operationId}),/catalog_offering_batch_mixed_types/)
  receiptTotal=1
  await assert.rejects(client.publishOfferingBatch({document,operationId},{intervalMs:0}),error=>
   error.status===502&&error.body.error==='catalog_offering_publication_receipt_invalid')
 })
})

test('withdraws an exact offering and reads its retained versions through the signed controller transport',async()=>{
 const reference={type:'Product',id:safe.resourceUuid}
 const base=`/${ctx.tenantId}/cds-${ctx.jurisdiction}/v1/${ctx.sector}/organization/org.schema/Catalog`
 await serve(async(req,res,message)=>{
  const action=req.url.slice(base.length)
  const history=action.startsWith('/_history')
  const operationId=`${history?'history':'withdraw'}-${safe.resourceUuid}`
  assert.equal(message.thid,operationId)
  if(action=== '/_history'||action=== '/_unpublish'){
   assert.deepEqual(message.body,{data:reference})
   res.writeHead(202);res.end('{}');return
  }
  assert.equal(action,history?'/_history-response':'/_unpublish-response')
  reply(res,{iss:providerDid,aud:controllerDid,thid:operationId,
   ...(history?{type:'org.schema.catalog-history',body:{versions:[]}}:{type:'org.schema.catalog-publication',body:{total:1}})})
 },async baseUrl=>{
  const client=new WorkforceClient(options(baseUrl))
  assert.deepEqual(await client.unpublishOffering({...reference,operationId:`withdraw-${safe.resourceUuid}`},{intervalMs:0}),{total:1})
  assert.deepEqual(await client.getOfferingHistory({...reference,operationId:`history-${safe.resourceUuid}`},{intervalMs:0}),{versions:[]})
 })
})

for(const {contact,selectedRole} of [{contact:phone,selectedRole:role},{contact:email,selectedRole:role},{contact:email,selectedRole:MultichannelPermissionRoleClaims.Researcher},{contact:phone,selectedRole:`ISCO-08|${Isco08Occupations.Firefighter.code}`}])test(`provisions canonical ${selectedRole} for exact ${contact.contactKind} employee before its separately bound seat`,async()=>{
 const role=selectedRole,messages=[]
 await serve(async(req,res,message)=>{
  messages.push({path:req.url,message})
  assert.equal(req.headers.authorization,'Bearer synthetic-verified-controller-token')
  assert.equal(message.client_id,'registered-controller-client')
  if(!req.url.endsWith('-response')){
   if(req.url.includes('/Employee/')){
    const entry=message.body.data[0]
    assert.equal(entry.resource.id,safe.resourceUuid)
    assert.equal(entry.resource.meta.claims[Person.HasOccupation],role)
    assert.equal(entry.resource.meta.claims[contact.contactKind==='phone'?Person.Telephone:Person.Email],contact.contact)
    assert.equal(Object.hasOwn(entry.resource.meta.claims,contact.contactKind==='phone'?Person.Email:Person.Telephone),false)
   }else{
    const entry=message.body.data[0]
    assert.equal(entry.meta.subjectId,safe.resourceUuid)
    assert.equal(entry.meta.subjectDid,employeeDid(contact,role))
   }
   res.writeHead(202,{'content-type':'application/json'});res.end('{}');return
  }
  reply(res,envelope(message,req.url.includes('/Employee/')?tenantIssuer:providerDid,[req.url.includes('/Employee/')?employeeRow(contact,role):licenseRow(contact,role)]))
 },async baseUrl=>{
  const result=await new WorkforceClient(options(baseUrl)).provisionEmployee({operationId:safe.resourceUuid,contact,role},{intervalMs:0})
  assert.equal(result.employeeResourceId,safe.resourceUuid)
  assert.equal(result.employeeDid,employeeDid(contact,role))
  assert.equal(result.activationCode,'synthetic-activation-code')
  assert.equal(messages.length,4)
  assert.match(messages[0].path,/\/entity\/org.schema\/Employee\/_batch$/u)
  assert.equal(messages[2].path,`/host/cds-${ctx.jurisdiction}/v1/${ctx.sector}/${ctx.tenantId}/identity/auth/_issue`)
  assert.equal(messages[3].path,`/host/cds-${ctx.jurisdiction}/v1/${ctx.sector}/${ctx.tenantId}/identity/auth/_issue-response`)
 })
})

test('preserves foreign-controller GW denial before licence requests',async()=>{
 let calls=0
 await serve(async(_req,res)=>{calls++;res.writeHead(403,{'content-type':'application/json'});res.end('{"error":"forbidden"}')},async baseUrl=>{
  await assert.rejects(new WorkforceClient(options(baseUrl)).provisionEmployee({operationId:safe.resourceUuid,contact:phone,role}),error=>error.status===403)
  assert.equal(calls,1)
 })
})

test('rejects a different employee contact in the authoritative receipt before reserving a seat',async()=>{
 let calls=0
 await serve(async(req,res,message)=>{calls++;if(!req.url.endsWith('-response')){res.writeHead(202);res.end('{}');return}
  reply(res,envelope(message,tenantIssuer,[employeeRow(email)]))},async baseUrl=>{
  await assert.rejects(new WorkforceClient(options(baseUrl)).provisionEmployee({operationId:safe.resourceUuid,contact:phone,role}),/employee.*binding/iu)
  assert.equal(calls,2)
 })
})

test('rejects recipient contact or route substitution before any transport',async()=>{
 let calls=0
 const grant=createEmployeeActivationGrant({...phone,employeeDid:employeeDid(phone),employeeRoleCode:role,providerDid,routeContext:ctx,
  createdAt:new Date(),expiresAt:new Date(Date.now()+60000)})
 const client=new WorkforceClient({...options('http://127.0.0.1:1'),clientId:undefined,transportProfile:'pre-dcr-didcomm-encrypted',issuerDid:employeeDid(phone),fetchImpl:async()=>{calls++;throw new Error('unexpected request')}})
 const input={grant,verifiedContact:email,activationCode:'synthetic-activation-code',clientInstanceId:'synthetic-installation',publicJwks:[],redirectUris:['https://example.invalid/auth']}
 await assert.rejects(client.enrollEmployeeDevice(input),/contact.*binding/iu)
 await assert.rejects(client.enrollEmployeeDevice({...input,verifiedContact:phone,grant:{...grant,routeContext:{...ctx,sector:'animal-care'}}}),/route.*binding/iu)
 assert.equal(calls,0)
})

test('rejects changing the grant role while retaining the dentist actor before any transport',async()=>{
 let calls=0
 const grant=createEmployeeActivationGrant({...phone,employeeDid:employeeDid(phone),employeeRoleCode:HealthcareActorRoles.MedicalDoctors,providerDid,routeContext:ctx,
  createdAt:new Date(),expiresAt:new Date(Date.now()+60000)})
 const client=new WorkforceClient({...options('http://127.0.0.1:1'),clientId:undefined,transportProfile:'pre-dcr-didcomm-encrypted',issuerDid:employeeDid(phone),fetchImpl:async()=>{calls++;throw new Error('unexpected request')}})
 await assert.rejects(client.enrollEmployeeDevice({grant,verifiedContact:phone,activationCode:'synthetic-activation-code',clientInstanceId:'synthetic-installation',
  publicJwks:[{kty:'AKP',alg:'ML-DSA-44',kid:'synthetic-signing',pub:'synthetic-signing'},
   {kty:'OKP',crv:'ML-KEM-768',kid:'synthetic-encryption',x:'synthetic-encryption'}],redirectUris:['https://example.invalid/auth']}),/role.*binding/iu)
 assert.equal(calls,0)
})

for(const {includeActorSigning,loopback,omitManagementToken=false,registrationManagementToken='synthetic-registration-token',malformed=false,selectedRole=role} of [{includeActorSigning:false,loopback:false},{includeActorSigning:true,loopback:false},{includeActorSigning:true,loopback:true},{includeActorSigning:true,loopback:false,omitManagementToken:true},{includeActorSigning:true,loopback:false,registrationManagementToken:'',malformed:true},{includeActorSigning:true,loopback:false,registrationManagementToken:42,malformed:true},{includeActorSigning:true,loopback:false,selectedRole:MultichannelPermissionRoleClaims.Researcher},{includeActorSigning:true,loopback:false,selectedRole:`ISCO-08|${Isco08Occupations.Firefighter.code}`}])test(`recipient ${selectedRole} registers exact actor/profile keys without Employee mutation; actor-signing=${includeActorSigning}; loopback=${loopback}; optional-RAT-absent=${omitManagementToken}; malformed=${malformed}; token-type=${typeof registrationManagementToken}`,async()=>{
 const role=selectedRole,messages=[]
 const grant=createEmployeeActivationGrant({...phone,employeeDid:employeeDid(phone,role),employeeRoleCode:role,providerDid,routeContext:ctx,
  createdAt:new Date(),expiresAt:new Date(Date.now()+60000)})
 const publicJwks=[{kty:'AKP',alg:'ML-DSA-44',kid:'synthetic-signing',pub:'synthetic-public-signing'},
  {kty:'OKP',crv:'ML-KEM-768',kid:'synthetic-encryption',x:'synthetic-public-encryption'},...(includeActorSigning?[actorSigningJwk]:[])]
 const redirectUris=loopback?['http://localhost:4338/__/auth/handler','http://localhost:4318/__/auth/handler','http://127.0.0.1:4337/__/auth/handler','http://[::1]:4317/__/auth/handler']:['https://example.invalid/auth']
 await serve(async(req,res,message)=>{
  messages.push({path:req.url,message,authorization:req.headers.authorization})
  assert.equal(req.url.includes('/Employee/'),false)
  assert.equal(Object.hasOwn(message,'client_id'),false)
  if(/\/identity\/auth\/_exchange(?:-response)?$/u.test(req.url)){
   assert.equal(req.headers.authorization,'Bearer synthetic-verified-recipient-token')
   if(req.url.endsWith('-response'))reply(res,{iss:providerDid,aud:message.iss,thid:message.thid,
    body:{initial_access_token:'synthetic-initial-access-token',token_type:'Bearer',expires_in:60,scope:'dcr:register'}})
   else{res.writeHead(202);res.end('{}')}
   return
  }
  assert.equal(req.headers.authorization,'Bearer synthetic-initial-access-token')
  if(req.url.endsWith('-response'))reply(res,envelope(message,gatewayDid,[{type:'openid-dcr-request',response:{status:'201'},resource:{
   resourceType:'Device',id:'synthetic-client',client_id:'synthetic-client',...(omitManagementToken?{}:{registration_access_token:registrationManagementToken}),registration_client_uri:'https://example.invalid/registration'}}]))
  else{
   assert.equal(message.body.actor_did,grant.employeeDid)
   assert.equal(message.body.profile_did,grant.employeeDid)
   assert.equal(message.body.ext_device_info.device_id,'synthetic-installation')
   assert.deepEqual(message.body.jwks.keys,publicJwks)
   assert.deepEqual(message.body.redirect_uris,redirectUris)
   res.writeHead(202);res.end('{}')
  }
 },async baseUrl=>{
  const pending=new WorkforceClient({...options(baseUrl),issuerDid:grant.employeeDid,bearerToken:'synthetic-verified-recipient-token',
   clientId:undefined,tenantIssuer:undefined,transportProfile:'pre-dcr-didcomm-encrypted',secureTransportAdapter:adapter,allowLoopbackRedirectUris:loopback}).enrollEmployeeDevice({grant,verifiedContact:phone,activationCode:'synthetic-activation-code',
    clientInstanceId:'synthetic-installation',publicJwks,redirectUris},{intervalMs:0})
  if(malformed){await assert.rejects(pending,/workforce_device_registration_binding_invalid/u);return}
  const result=await pending
  assert.equal(result.clientId,'synthetic-client')
  assert.equal(result.employeeDid,grant.employeeDid)
  assert.equal(result.role,role)
  assert.deepEqual(result.routeContext,ctx)
  assert.equal(messages.length,4)
 })
})

test('keeps HTTPS default and denies nonloopback HTTP or credential-bearing callbacks despite local opt-in',async()=>{
 const grant=createEmployeeActivationGrant({...phone,employeeDid:employeeDid(phone),employeeRoleCode:role,providerDid,routeContext:ctx,
  createdAt:new Date(),expiresAt:new Date(Date.now()+60000)})
 const publicJwks=[{kty:'AKP',alg:'ML-DSA-44',kid:'synthetic-signing',pub:'synthetic-public-signing'},
  {kty:'OKP',crv:'ML-KEM-768',kid:'synthetic-encryption',x:'synthetic-public-encryption'}]
 const deceptiveCallback=new URL('http://localhost:4338/auth');deceptiveCallback.hostname=`localhost.${safe.domain}`
 const credentialCallback=new URL('http://localhost:4338/auth');credentialCallback.username='synthetic-user';credentialCallback.password='synthetic-secret'
 for(const [allowLoopbackRedirectUris,uri] of [[false,'http://localhost:4338/__/auth/handler'],[true,'http://example.invalid/auth'],
  [true,deceptiveCallback.href],[true,credentialCallback.href],[true,'https://example.invalid/auth#fragment']]){
  let calls=0
  const client=new WorkforceClient({...options('http://127.0.0.1:1'),clientId:undefined,transportProfile:'pre-dcr-didcomm-encrypted',issuerDid:grant.employeeDid,
   allowLoopbackRedirectUris,fetchImpl:async()=>{calls++;throw new Error('unexpected transport')}})
  await assert.rejects(client.enrollEmployeeDevice({grant,verifiedContact:phone,activationCode:'synthetic-activation-code',clientInstanceId:'synthetic-installation',publicJwks,redirectUris:[uri]}),/redirects_invalid/u)
  assert.equal(calls,0)
 }
})

test('rejects duplicate key IDs, private or symmetric material and ungoverned additional keys before transport',async()=>{
 const grant=createEmployeeActivationGrant({...phone,employeeDid:employeeDid(phone),employeeRoleCode:role,providerDid,routeContext:ctx,
  createdAt:new Date(),expiresAt:new Date(Date.now()+60000)})
 const pair=[{kty:'AKP',alg:'ML-DSA-44',kid:'synthetic-signing',pub:'synthetic-public-signing'},
  {kty:'OKP',crv:'ML-KEM-768',kid:'synthetic-encryption',x:'synthetic-public-encryption'}]
 const invalidSets=[
  [{...pair[0],k:'synthetic-secret'},pair[1]],
  [...pair,{...actorSigningJwk,d:'synthetic-private'}],
  [...pair,{...actorSigningJwk,k:'synthetic-secret'}],
  [...pair,{...actorSigningJwk,kid:pair[0].kid}],
  [...pair,{...actorSigningJwk,alg:'ES256'}],
  [...pair,{...actorSigningJwk,crv:'P-256'}],
  [...pair,{...actorSigningJwk,use:'enc'}],
  [...pair,{kty:'oct',kid:'synthetic-symmetric',k:'synthetic-secret'}],
  [...pair,actorSigningJwk,{...actorSigningJwk,kid:'another-actor-key'}],
 ]
 for(const publicJwks of invalidSets){
  let calls=0
  const client=new WorkforceClient({...options('http://127.0.0.1:1'),clientId:undefined,transportProfile:'pre-dcr-didcomm-encrypted',issuerDid:grant.employeeDid,fetchImpl:async()=>{calls++;throw new Error('unexpected transport')}})
  await assert.rejects(client.enrollEmployeeDevice({grant,verifiedContact:phone,activationCode:'synthetic-activation-code',clientInstanceId:'synthetic-installation',publicJwks,redirectUris:['https://example.invalid/auth']}),/public_keys_required/u)
  assert.equal(calls,0)
 }
})

for(const invalidRole of ['ISCO-08|9999','unsupported|2131','ISCO-08|2131|extra','ISCO-08|x2131'])test(`denies ungoverned workforce role ${invalidRole} before transport`,async()=>{
 let calls=0;const client=new WorkforceClient({...options('http://127.0.0.1:1'),fetchImpl:async()=>{calls++;throw new Error('unexpected request')}});
 await assert.rejects(client.provisionEmployee({operationId:safe.resourceUuid,contact:email,role:invalidRole}),/workforce_role_invalid/u);assert.equal(calls,0);
 const grant=createEmployeeActivationGrant({...email,employeeDid:employeeDid(email,invalidRole),employeeRoleCode:invalidRole,providerDid,routeContext:ctx,createdAt:new Date(),expiresAt:new Date(Date.now()+60000)});
 const recipient=new WorkforceClient({...options('http://127.0.0.1:1'),clientId:undefined,tenantIssuer:undefined,transportProfile:'pre-dcr-didcomm-encrypted',issuerDid:grant.employeeDid,fetchImpl:async()=>{calls++;throw new Error('unexpected request')}});
 await assert.rejects(recipient.enrollEmployeeDevice({grant,verifiedContact:email,activationCode:'synthetic-activation-code',clientInstanceId:'synthetic-installation',publicJwks:[],redirectUris:['https://example.invalid/auth']}),/workforce_recipient_grant_invalid/u);assert.equal(calls,0);
});

test('uses the registered employee as self-alias target and confirms the write with a distinct read', async () => {
 const actorDid = employeeDid(email)
 const employeeClientId = 'registered-employee-client'
 const alternateName = safe.individualGivenName
 const path = `/${ctx.tenantId}/cds-${ctx.jurisdiction}/v1/${ctx.sector}/entity/org.schema/Employee/_batch`
 const operations = []
 const threads = new Set()
 let saved = ''
 let receiptClaims
 await serve(async (req, res, message) => {
  assert.equal(message.iss, actorDid)
  assert.equal(message.aud, providerDid)
  assert.equal(message.client_id, employeeClientId)
  if (req.url === path) {
   const [entry] = message.body.data
   assert.equal(message.body.data.length, 1)
   assert.equal(entry.type, GatewayRequestEntryTypes.EmployeeForm)
   // No browser-chosen workforce identifier or claim other than alternateName crosses the boundary.
   assert.deepEqual(entry.resource, entry.request.method === 'PATCH'
    ? { resourceType: 'Employee', meta: { claims: { [Person.AlternateName]: alternateName } } }
    : { resourceType: 'Employee' })
   assert.equal(threads.has(message.thid), false)
   threads.add(message.thid)
   operations.push(entry.request.method)
   if (entry.request.method === 'PATCH') saved = alternateName
   res.writeHead(202); res.end('{}'); return
  }
  assert.equal(req.url, path + '-response')
  assert.equal(threads.has(message.thid), true)
  reply(res, { ...envelope(message, tenantIssuer, []), body: { resourceType: 'Bundle', type: 'batch-response', data: [
   { type: GatewayRequestEntryTypes.EmployeeForm, response: { status: '200' }, resource: {
    id: safe.resourceUuid, type: 'Person', meta: { claims: receiptClaims ?? { [Person.AlternateName]: saved } },
   } },
  ] } })
 }, async baseUrl => {
  const client = new WorkforceClient({ ...options(baseUrl), issuerDid: actorDid, clientId: employeeClientId })
  assert.deepEqual(await client.readOwnEmployeeAlternateName({ intervalMs: 0 }), { employeeResourceId: safe.resourceUuid, alternateName: '' })
  assert.deepEqual(await client.updateOwnEmployeeAlternateName(' ' + alternateName + ' ', { intervalMs: 0 }),
   { employeeResourceId: safe.resourceUuid, alternateName })
  assert.deepEqual(operations, ['GET', 'PATCH', 'GET'])
  receiptClaims = { [Person.AlternateName]: alternateName, [Person.FamilyName]: 'Unexpected legal name' }
  await assert.rejects(client.readOwnEmployeeAlternateName({ intervalMs: 0 }), /workforce_employee_alternate_name_receipt_invalid/)
  await assert.rejects(client.updateOwnEmployeeAlternateName('embedded\nnewline', { intervalMs: 0 }), /workforce_employee_alternate_name_invalid/)
  assert.deepEqual(operations, ['GET', 'PATCH', 'GET', 'GET'])
 })
})
