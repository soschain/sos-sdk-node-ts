import {createHash} from 'node:crypto'
import {publicOfferingResourceKey,readPublicOfferingSubmission,type PublicOffering,type PublicOfferingPublicationScope} from 'antifraud-data-utils-ts/public-offering-catalog'
import {HealthcareServiceClaim} from 'fhir-data-utils-ts/claims'
import {ClaimsPlaceSchemaorg} from 'sos-data-utils-ts/place-service-directory'
import {buildOrganizationScopedResourceUrn} from 'sos-data-utils-ts/organization-scoped-resource-identity'
import {buildOrganizationAuthorizationUrnCds} from 'sos-data-utils-ts/organization-authorization-urn'
import {expandAvailability} from 'sos-data-utils-ts/scheduling'
import type {TransactionalVaultRepository} from './transactional-vault.js'

export type OrganizationCatalogVaultResource=Readonly<{resourceType:string;id:string;meta:Readonly<{claims:Readonly<Record<string,unknown>>}>}>
type Availability = Parameters<typeof expandAvailability>[0]
export type OrganizationServiceCalendarRules = Pick<Availability,
  'healthcareServiceReference'|'startDate'|'endDate'|'timeZone'|'slotMinutes'|'periods'|'exceptions'> &
  Readonly<{locationReference:string}>
export type OrganizationServiceCalendar = OrganizationServiceCalendarRules & Availability & Readonly<{
  organizationUrn:string;departmentUuid:string;serviceUuid:string;scheduleUuidsByLocation:Readonly<Record<string,string>>
}>
export type OrganizationCatalogVaultSnapshot=Readonly<{
  revision:number
  resources:readonly OrganizationCatalogVaultResource[]
  calendars?:readonly OrganizationServiceCalendar[]
  publicProfile?:Readonly<Record<string,unknown>>
  publishedOfferings?:readonly PublicOffering[]
  reviewedOfferings?:readonly PublicOffering[]
  publicationCount?:number
}>
export type OrganizationCatalogVaultOperation=Readonly<{kind:'read'}>
  |Readonly<{kind:'save';expectedRevision:number;resources:readonly OrganizationCatalogVaultResource[];publicProfile?:Readonly<Record<string,unknown>>}>
  |Readonly<{kind:'save-calendar';expectedRevision:number;calendar:OrganizationServiceCalendarRules}>
  |Readonly<{kind:'replace-offering-catalogue';expectedRevision:number;document:unknown}>
  |Readonly<{kind:'upsert-offering-batch';expectedRevision:number;document:unknown}>
type RecordValue=OrganizationCatalogVaultSnapshot&Readonly<{id:string;organizationReference:string;expiresAt:number}>
const failure=(code:string,status:number)=>Object.assign(new Error(code),{status})

/** Organization-scoped catalog persistence. The host authenticates the principal and validates governed resource builders before execution. */
export class OrganizationCatalogVaultProvider{
  private readonly id:string
  constructor(private readonly options:Readonly<{store:TransactionalVaultRepository;collection:string;organizationReference:string;expiresAt:number;publication?:PublicOfferingPublicationScope}>){
    if(!options.collection||!/^Organization\/[A-Za-z0-9.-]{1,64}$/u.test(options.organizationReference)||!Number.isFinite(options.expiresAt))throw new TypeError('catalog_scope_invalid')
    this.id=createHash('sha256').update(options.organizationReference).digest('hex')
  }
  async execute(operation:OrganizationCatalogVaultOperation):Promise<OrganizationCatalogVaultSnapshot>{
    if(this.options.expiresAt<=Date.now())throw failure('catalog_expired',403)
    if(operation?.kind==='read')return this.project(await this.options.store.get<RecordValue>(this.options.collection,this.id))
    if(operation?.kind!=='save'&&operation?.kind!=='save-calendar'&&operation?.kind!=='replace-offering-catalogue'&&operation?.kind!=='upsert-offering-batch'){
      throw new TypeError('catalog_operation_invalid')
    }
    if(!Number.isSafeInteger(operation.expectedRevision)||operation.expectedRevision<0)throw new TypeError('catalog_operation_invalid')
    const updates=operation.kind==='save'?operation.resources:[]
    if(!Array.isArray(updates)||updates.length>128)throw new TypeError('catalog_operation_invalid')
    for(const resource of updates){
      if(!resource||!['Organization','Place','Location','HealthcareService','Service','Product'].includes(resource.resourceType)||!/^[A-Za-z0-9.-]{1,64}$/u.test(resource.id)||!resource.meta?.claims||typeof resource.meta.claims!=='object'||Array.isArray(resource.meta.claims))throw new TypeError('catalog_resource_invalid')
    }
    if(Buffer.byteLength(JSON.stringify(operation))>24_000)throw failure('catalog_request_too_large',413)
    const submission=operation.kind==='replace-offering-catalogue'||operation.kind==='upsert-offering-batch'
      ?this.readPublication(operation.document):undefined
    if(operation.kind==='upsert-offering-batch'){
      const type=submission?.[0]?.type
      if((type!=='Product'&&type!=='Service')||submission?.some(offering=>offering.type!==type)){
        throw new TypeError('catalog_offering_batch_mixed_types')
      }
    }
    return this.options.store.runTransaction(async tx=>{
      const current=this.project(await tx.get<RecordValue>(this.options.collection,this.id))
      if(current.revision!==operation.expectedRevision)throw failure('catalog_revision_conflict',409)
      const resources=new Map(current.resources.map(resource=>[`${resource.resourceType}/${resource.id}`,resource]))
      for(const resource of updates)resources.set(`${resource.resourceType}/${resource.id}`,resource)
      if(resources.size>128)throw failure('catalog_capacity_exceeded',409)
      const calendars=operation.kind==='save-calendar'
        ?saveServiceCalendar(current.calendars??[],resources,operation.calendar,this.options.organizationReference)
        :current.calendars
      const publicProfile=(operation.kind==='save'?operation.publicProfile:undefined)??current.publicProfile
      const publishedOfferings=operation.kind==='replace-offering-catalogue'?submission:current.publishedOfferings
      const reviewed=new Map(current.reviewedOfferings?.map(offering=>[publicOfferingResourceKey(offering),offering]))
      for(const resource of updates){
        if(resource.resourceType==='Product'||resource.resourceType==='Service'){
          reviewed.delete(publicOfferingResourceKey({type:resource.resourceType,id:resource.id}))
        }
      }
      if(operation.kind==='upsert-offering-batch'){
        for(const offering of submission??[])reviewed.set(publicOfferingResourceKey(offering),offering)
      }
      const value:RecordValue={id:this.id,organizationReference:this.options.organizationReference,expiresAt:this.options.expiresAt,
        revision:current.revision+1,resources:[...resources.values()],...(calendars?{calendars}:{}),...(publicProfile?{publicProfile}:{}),
        ...(publishedOfferings?{publishedOfferings}:{}),...(reviewed.size?{reviewedOfferings:[...reviewed.values()]}:{})}
      await tx.put(this.options.collection,value)
      return {...this.project(value),...(operation.kind==='upsert-offering-batch'?{publicationCount:submission?.length}:{})}
    })
  }
  private readPublication(document:unknown):readonly PublicOffering[]{
    if(!this.options.publication)throw failure('catalog_publication_scope_required',403)
    return readPublicOfferingSubmission(document,this.options.publication)
  }
  private project(record:RecordValue|undefined):OrganizationCatalogVaultSnapshot{
    if(!record||record.expiresAt<=Date.now())return {revision:0,resources:[]}
    if(record.organizationReference!==this.options.organizationReference)throw failure('catalog_scope_forbidden',403)
    return {revision:record.revision,resources:record.resources,...(record.calendars?{calendars:record.calendars}:{}),...(record.publicProfile?{publicProfile:record.publicProfile}:{}),
      ...(record.publishedOfferings?{publishedOfferings:record.publishedOfferings}:{}),
      ...(record.reviewedOfferings?{reviewedOfferings:record.reviewedOfferings}:{}),
    }
  }
}

const claimValues=(resource:OrganizationCatalogVaultResource,key:string):string[]=>{
  const value=resource.meta.claims[key]
  return value===undefined?[]:(Array.isArray(value)?value:[value]).map(String)
}

function saveServiceCalendar(
  calendars:readonly OrganizationServiceCalendar[],
  resources:ReadonlyMap<string,OrganizationCatalogVaultResource>,
  input:OrganizationServiceCalendarRules,
  organizationReference:string,
):readonly OrganizationServiceCalendar[]{
  const {healthcareServiceReference,locationReference,startDate,endDate,timeZone,slotMinutes,periods,exceptions}=input??{}
  const service=resources.get(healthcareServiceReference)
  const place=resources.get(`Place/${locationReference?.replace(/^Location\//u,'')}`)
  if(service?.resourceType!=='HealthcareService'||!claimValues(service,HealthcareServiceClaim.Active).includes('true')){
    throw new TypeError('catalog_calendar_service_invalid')
  }
  if(!place||locationReference!==`Location/${place.id}`||!claimValues(service,HealthcareServiceClaim.Location).includes(locationReference)){
    throw new TypeError('catalog_calendar_location_invalid')
  }
  const department=resources.get(claimValues(service,HealthcareServiceClaim.Organization)[0])
  const serviceType=claimValues(service,HealthcareServiceClaim.ServiceType).find(type=>type.includes('|'))
  if(department?.resourceType!=='Organization'||!serviceType)throw new TypeError('catalog_calendar_service_invalid')
  const limit=366*86_400_000
  const duration=Date.parse(endDate)-Date.parse(startDate)
  if(!/^\d{4}-\d{2}-\d{2}$/u.test(startDate)||!/^\d{4}-\d{2}-\d{2}$/u.test(endDate)||!Number.isFinite(duration)||duration<0||duration>limit
    ||typeof timeZone!=='string'||!timeZone||!Array.isArray(periods)||!Array.isArray(exceptions)||periods.length+exceptions.length>32
    ||[...periods,...exceptions].some(rule=>rule?.locationReferences?.length!==1||rule.locationReferences[0]!==locationReference)
    ||exceptions.some(rule=>!['restrict','expand'].includes(rule.effect)||!rule.recurrence||!['weekly','monthly'].includes(rule.recurrence.frequency)||!Number.isInteger(rule.recurrence.dayOfWeek))){
    throw new TypeError('catalog_calendar_rules_invalid')
  }
  const previous=calendars.find(calendar=>calendar.healthcareServiceReference===healthcareServiceReference&&calendar.locationReference===locationReference)
  const organizationUrn=previous?.organizationUrn??buildOrganizationAuthorizationUrnCds({
    jurisdiction:claimValues(place,ClaimsPlaceSchemaorg.addressCountry)[0],identifierType:'uuid',identifierValue:organizationReference.slice('Organization/'.length),
  })
  const departmentUuid=department.id,serviceUuid=service.id
  const departmentUrn=buildOrganizationScopedResourceUrn({parentUrn:organizationUrn,kind:'department',resourceUuid:departmentUuid})
  const serviceUrn=buildOrganizationScopedResourceUrn({parentUrn:departmentUrn,kind:'service',resourceUuid:serviceUuid})
  const scheduleUrn=buildOrganizationScopedResourceUrn({parentUrn:serviceUrn,kind:'schedule',resourceUuid:place.id})
  const scheduleUuidsByLocation={[locationReference]:place.id}
  const scheduleUrnsByLocation={[locationReference]:scheduleUrn}
  const resourceActorReferencesByLocation={[locationReference]:[locationReference]}
  const calendar={organizationUrn,departmentUuid,serviceUuid,scheduleUuidsByLocation,scheduleUrnsByLocation,resourceActorReferencesByLocation,
    healthcareServiceReference,locationReference,startDate,endDate,timeZone,slotMinutes,periods,exceptions,serviceType}
  // Validate source rules with the shared expander, keeping per-save expansion bounded to one date.
  try{expandAvailability({...calendar,endDate:startDate})}catch{throw new TypeError('catalog_calendar_rules_invalid')}
  if(calendars.length>=128&&!previous)throw failure('catalog_capacity_exceeded',409)
  return [...calendars.filter(item=>item!==previous),calendar]
}
