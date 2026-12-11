import {canonicalClinicalSubjectReference,FhirCodeSystems,type FhirBundle,type FhirBundleEntry,type FhirResource} from 'fhir-data-utils-ts'

export type PortalClinicalSummaryCoordinate=Readonly<{resourceType:string;sectionCode:string}>

function record(value:unknown):value is Record<string,unknown>{
 return value!==null&&typeof value==='object'&&!Array.isArray(value)
}

function referenceMatchesSubject(value:unknown,subject:string){
 if(!record(value)||typeof value.reference!=='string')return false
 try{return canonicalClinicalSubjectReference(value.reference)===canonicalClinicalSubjectReference(subject)}catch{return false}
}

/** Builds the authorized collection used by the IPS reader, without copying original-document provenance. */
export function projectClinicalSummary(subject:string,coordinates:readonly PortalClinicalSummaryCoordinate[],bundles:readonly FhirBundle[]):FhirBundle{
 const allowed=new Set(coordinates.map(({resourceType,sectionCode})=>`${resourceType}|${sectionCode}`))
 const entries:FhirBundleEntry[]=[]
 const sections=new Map<string,{code:{coding:readonly [{system:string;code:string}]};entry:{reference:string}[]}>()
 const projected=new Map<string,string>()
 for(const bundle of bundles){
  const source=bundle.entry??[]
  const composition=source.find(entry=>entry.resource?.resourceType==='Composition')?.resource
  if(!composition||!referenceMatchesSubject(composition.subject,subject))continue
  const aliases=new Map<string,FhirBundleEntry|null>()
  for(const entry of source){
   const resource=entry.resource
   if(!resource)continue
   const names=new Set([entry.fullUrl,resource.id?`${resource.resourceType}/${resource.id}`:undefined])
   if(resource.id&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu.test(resource.id))names.add(`urn:uuid:${resource.id}`)
   for(const name of names)if(name)aliases.set(name,aliases.has(name)?null:entry)
  }
  function visit(section:unknown,depth:number){
   if(depth>64||!record(section))return
   const code=record(section.code)&&Array.isArray(section.code.coding)
    ?section.code.coding.filter(record).find(value=>value.system===FhirCodeSystems.Loinc&&typeof value.code==='string')?.code
    :undefined
   if(typeof code==='string'&&Array.isArray(section.entry)){
    for(const link of section.entry){
     if(!record(link)||typeof link.reference!=='string')continue
     const entry=aliases.get(link.reference)
     const resource=entry?.resource
     if(!resource||!allowed.has(`${resource.resourceType}|${code}`))continue
     if([resource.subject,resource.patient].some(value=>value!==undefined&&!referenceMatchesSubject(value,subject)))continue
     const {contained:_contained,text:_narrative,...visible}=resource
     const identity=JSON.stringify(visible)
     let reference=projected.get(identity)
     if(!reference){
      reference=`urn:sos:ips:resource:${entries.length+1}`
      projected.set(identity,reference)
      entries.push({fullUrl:reference,resource:visible})
     }
     let sectionView=sections.get(code)
     if(!sectionView){
      sectionView={code:{coding:[{system:FhirCodeSystems.Loinc,code}]},entry:[]}
      sections.set(code,sectionView)
     }
     if(!sectionView.entry.some(link=>link.reference===reference))sectionView.entry.push({reference})
    }
   }
   if(Array.isArray(section.section))section.section.forEach(child=>visit(child,depth+1))
  }
  if(Array.isArray(composition.section))composition.section.forEach(section=>visit(section,0))
 }
 const composition:FhirResource={resourceType:'Composition',subject:{reference:subject},section:[...sections.values()]}
 return structuredClone({resourceType:'Bundle',type:'collection',entry:[{resource:composition},...entries]})
}
