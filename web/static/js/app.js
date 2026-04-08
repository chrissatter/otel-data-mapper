const state = {
  detectors: [],
  selectedDetector: null,
  recordSelections: {},
  hiddenColumns: new Set(),
  currentAnalysis: null,
  selectedType: null,
  typePatterns: {},
  fieldOrigins: {},
  fieldExtractorsByType: {},
  fieldExtractorsLoaded: false,
  columnWidths: {},
  sortColumn: null,
  sortDirection: null,
  cimPipeline: null,
  cimMappingResult: null,
};

const elements = {
  detectorList: document.getElementById("detectorList"),
  detectorPatternContainer: document.getElementById("detectorPatternContainer"),
  detectorPatternLabel: document.getElementById("detectorPatternLabel"),
  detectorPatternDescription: document.getElementById("detectorPatternDescription"),
  detectorPatternDisplay: document.getElementById("detectorPatternDisplay"),
  detectorPatternPretty: document.getElementById("detectorPatternPretty"),
  detectorPatternBreakdown: document.getElementById("detectorPatternBreakdown"),
  detectorPatternBreakdownBody: document.getElementById("detectorPatternBreakdownBody"),
  detectorsButton: document.getElementById("detectorsButton"),
  detectorsDialog: document.getElementById("detectorsDialog"),
  detectorsClose: document.getElementById("detectorsClose"),
  detectorsTableBody: document.getElementById("detectorsTableBody"),
  detectorPatternDialog: document.getElementById("detectorPatternDialog"),
  detectorPatternClose: document.getElementById("detectorPatternClose"),
  detectorPatternDialogLabel: document.getElementById("detectorPatternDialogLabel"),
  detectorPatternDialogDescription: document.getElementById("detectorPatternDialogDescription"),
  detectorPatternDialogDisplay: document.getElementById("detectorPatternDialogDisplay"),
  detectorPatternDialogPretty: document.getElementById("detectorPatternDialogPretty"),
  detectorPatternDialogBreakdown: document.getElementById("detectorPatternDialogBreakdown"),
  detectorPatternDialogBreakdownBody: document.getElementById("detectorPatternDialogBreakdownBody"),
  analysisView: document.getElementById("analysisView"),
  introCard: document.getElementById("introCard"),
  analysisTitle: document.getElementById("analysisTitle"),
  analysisSummary: document.getElementById("analysisSummary"),
  typeList: document.getElementById("typeList"),
  typePatternContainer: document.getElementById("typePatternContainer"),
  typePatternLabel: document.getElementById("typePatternLabel"),
  typePatternDisplay: document.getElementById("typePatternDisplay"),
  fieldCatalog: document.getElementById("fieldCatalog"),
  metricList: document.getElementById("metricList"),
  recordTable: document.getElementById("recordTable"),
  recordHeader: document.getElementById("recordHeader"),
  hiddenColumns: document.getElementById("hiddenColumns"),
  notesList: document.getElementById("notesList"),
  samplesButton: document.getElementById("samplesButton"),
  uploadToggle: document.getElementById("uploadToggle"),
  heroActions: document.getElementById("heroActions"),
  heroSamplesButton: document.getElementById("heroSamplesButton"),
  heroUploadButton: document.getElementById("heroUploadButton"),
  uploadDialog: document.getElementById("uploadDialog"),
  uploadClose: document.getElementById("uploadClose"),
  uploadTextarea: document.getElementById("uploadTextarea"),
  uploadSubmit: document.getElementById("uploadSubmit"),
  pipelineSection: document.getElementById("pipelineSection"),
  pipelineToggle: document.getElementById("pipelineToggle"),
  pipelineContent: document.getElementById("pipelineContent"),
  pipelineDescription: document.getElementById("pipelineDescription"),
  pipelineConfig: document.getElementById("pipelineConfig"),
  copyPipeline: document.getElementById("copyPipeline"),
  copyPipelineStatements: document.getElementById("copyPipelineStatements"),
  mapNormalizedOcsf: document.getElementById("mapNormalizedOcsf"),
  mapNormalizedCim: document.getElementById("mapNormalizedCim"),
  mapElastic: document.getElementById("mapElastic"),
  mapServiceNow: document.getElementById("mapServiceNow"),
  mapCmdb: document.getElementById("mapCmdb"),
  ocsfSection: document.getElementById("ocsfSection"),
  ocsfToggle: document.getElementById("ocsfToggle"),
  ocsfContent: document.getElementById("ocsfContent"),
  ocsfDescription: document.getElementById("ocsfDescription"),
  ocsfConfig: document.getElementById("ocsfConfig"),
  copyOcsf: document.getElementById("copyOcsf"),
  mapCim: document.getElementById("mapCim"),
  cimSection: document.getElementById("cimSection"),
  cimToggle: document.getElementById("cimToggle"),
  cimToggleLabel: document.getElementById("cimToggleLabel"),
  cimContent: document.getElementById("cimContent"),
  cimDescription: document.getElementById("cimDescription"),
  cimConfig: document.getElementById("cimConfig"),
  copyCim: document.getElementById("copyCim"),
  otelVersionValue: document.getElementById("otelVersionValue"),
  exportCsvButton: document.getElementById("exportCsvButton"),
  recordsToggle: document.getElementById("recordsToggle"),
  recordsContent: document.getElementById("recordsContent"),
  ocsfRecordsToggle: document.getElementById("ocsfRecordsToggle"),
  ocsfRecordsContent: document.getElementById("ocsfRecordsContent"),
  ocsfRecordHeader: document.getElementById("ocsfRecordHeader"),
  ocsfRecordTable: document.getElementById("ocsfRecordTable"),
  exportOcsfCsvButton: document.getElementById("exportOcsfCsvButton"),
  cimDialog: document.getElementById("cimDialog"),
  cimClose: document.getElementById("cimClose"),
  cimTableBody: document.getElementById("cimTableBody"),
  cimDialogTitle: document.getElementById("cimDialogTitle"),
  cimDialogDescription: document.getElementById("cimDialogDescription"),
  cimFieldHeader: document.getElementById("cimFieldHeader"),
  serviceNowUploadContainer: document.getElementById("serviceNowUploadContainer"),
  serviceNowUploadButton: document.getElementById("serviceNowUploadButton"),
  serviceNowUploadInput: document.getElementById("serviceNowUploadInput"),
  mapperExplorerButton: document.getElementById("mapperExplorerButton"),
  mapperExplorerDialog: document.getElementById("mapperExplorerDialog"),
  mapperExplorerClose: document.getElementById("mapperExplorerClose"),
  mapperExplorerTableBody: document.getElementById("mapperExplorerTableBody"),
  mapperExplorerPatternDialog: document.getElementById("mapperExplorerPatternDialog"),
  mapperExplorerPatternClose: document.getElementById("mapperExplorerPatternClose"),
  mapperExplorerPatternTitle: document.getElementById("mapperExplorerPatternTitle"),
  mapperExplorerPatternSubtitle: document.getElementById("mapperExplorerPatternSubtitle"),
  mapperExplorerFieldTableBody: document.getElementById("mapperExplorerFieldTableBody"),
};

const RESERVED_ATTRIBUTE_KEYS = new Set([
  "timestamp",
  "@timestamp",
  "severity",
  "log.level",
  "body",
  "raw",
  "type",
  "message",
  "config.raw",
]);
const defaultOtelVersion = "1.24.0";
const MIN_COLUMN_WIDTH = 80;
const DEFAULT_COLUMN_WIDTHS = {
  raw: 250,
  body: 400,
};
const OCSF_CIM_RULES = [
  {
    cimField: "_time",
    destinationAttribute: "_time",
    valueType: "string",
    sources: [
      { path: ["timestamp"], attribute: "timestamp", label: "timestamp" },
      { path: ["attributes", "@timestamp"], attribute: "@timestamp", label: "@timestamp" },
      { path: ["attributes", "event.time"], attribute: "ocsf.event.time", label: "ocsf.event.time" },
    ],
  },
  {
    cimField: "src_ip",
    destinationAttribute: "src_ip",
    valueType: "string",
    sources: [
      { path: ["attributes", "src.ip"], attribute: "ocsf.src.ip", label: "ocsf.src.ip" },
      { path: ["attributes", "client.ip"], attribute: "client.ip", label: "client.ip" },
      { path: ["attributes", "source.ip"], attribute: "source.ip", label: "source.ip" },
    ],
  },
  {
    cimField: "src_port",
    destinationAttribute: "src_port",
    valueType: "number",
    sources: [
      { path: ["attributes", "src.port"], attribute: "ocsf.src.port", label: "ocsf.src.port" },
      { path: ["attributes", "client.port"], attribute: "client.port", label: "client.port" },
      { path: ["attributes", "source.port"], attribute: "source.port", label: "source.port" },
    ],
  },
  {
    cimField: "src_user",
    destinationAttribute: "src_user",
    valueType: "string",
    sources: [
      { path: ["attributes", "actor.user.name"], attribute: "ocsf.actor.user.name", label: "ocsf.actor.user.name" },
      { path: ["attributes", "actor.user.id"], attribute: "ocsf.actor.user.id", label: "ocsf.actor.user.id" },
      { path: ["attributes", "user.name"], attribute: "user.name", label: "user.name" },
    ],
  },
  {
    cimField: "dest_ip",
    destinationAttribute: "dest_ip",
    valueType: "string",
    sources: [
      { path: ["attributes", "dst.ip"], attribute: "ocsf.dst.ip", label: "ocsf.dst.ip" },
      { path: ["attributes", "target.ip"], attribute: "ocsf.target.ip", label: "ocsf.target.ip" },
      { path: ["attributes", "destination.ip"], attribute: "destination.ip", label: "destination.ip" },
    ],
  },
  {
    cimField: "dest_port",
    destinationAttribute: "dest_port",
    valueType: "number",
    sources: [
      { path: ["attributes", "dst.port"], attribute: "ocsf.dst.port", label: "ocsf.dst.port" },
      { path: ["attributes", "target.port"], attribute: "ocsf.target.port", label: "ocsf.target.port" },
      { path: ["attributes", "destination.port"], attribute: "destination.port", label: "destination.port" },
    ],
  },
  {
    cimField: "dest_user",
    destinationAttribute: "dest_user",
    valueType: "string",
    sources: [
      { path: ["attributes", "target.user.name"], attribute: "ocsf.target.user.name", label: "ocsf.target.user.name" },
      { path: ["attributes", "target.user.id"], attribute: "ocsf.target.user.id", label: "ocsf.target.user.id" },
      { path: ["attributes", "destination.user.name"], attribute: "destination.user.name", label: "destination.user.name" },
    ],
  },
  {
    cimField: "severity",
    destinationAttribute: "severity",
    valueType: "string",
    sources: [
      { path: ["attributes", "severity"], attribute: "ocsf.severity", label: "ocsf.severity" },
      { path: ["severity"], attribute: "severity", label: "severity" },
    ],
  },
  {
    cimField: "signature",
    destinationAttribute: "signature",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.class_name"], attribute: "ocsf.event.class_name", label: "ocsf.event.class_name" },
      { path: ["attributes", "event.type"], attribute: "ocsf.event.type", label: "ocsf.event.type" },
    ],
  },
  {
    cimField: "action",
    destinationAttribute: "action",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.status"], attribute: "ocsf.event.status", label: "ocsf.event.status" },
      { path: ["attributes", "event.action"], attribute: "ocsf.event.action", label: "ocsf.event.action" },
      { path: ["status"], attribute: "status", label: "status" },
    ],
  },
  {
    cimField: "message",
    destinationAttribute: "message",
    valueType: "string",
    sources: [
      { path: ["attributes", "message"], attribute: "message", label: "message" },
      { path: ["message"], attribute: "message", label: "message" },
    ],
  },
  {
    cimField: "category",
    destinationAttribute: "category",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.category"], attribute: "ocsf.event.category", label: "ocsf.event.category" },
      { path: ["category"], attribute: "category", label: "category" },
    ],
  },
  {
    cimField: "app",
    destinationAttribute: "app",
    valueType: "string",
    sources: [
      { path: ["attributes", "service.name"], attribute: "service.name", label: "service.name" },
      { path: ["attributes", "observer.name"], attribute: "observer.name", label: "observer.name" },
    ],
  },
];

const CMDB_FIELD_RULES = [
  {
    cimField: "cmdb_ci",
    destinationAttribute: "cmdb.ci",
    valueType: "string",
    sources: [
      { path: ["attributes", "host.name"], attribute: "host.name", label: "host.name" },
      { path: ["attributes", "observer.name"], attribute: "observer.name", label: "observer.name" },
      { path: ["attributes", "resource.ed.cluster.name"], attribute: "resource.ed.cluster.name", label: "resource.ed.cluster.name" },
      { path: ["attributes", "service.name"], attribute: "service.name", label: "service.name" },
    ],
  },
  {
    cimField: "cmdb_application",
    destinationAttribute: "cmdb.application",
    valueType: "string",
    sources: [
      { path: ["attributes", "service.name"], attribute: "service.name", label: "service.name" },
      { path: ["attributes", "app.name"], attribute: "app.name", label: "app.name" },
      { path: ["attributes", "k8s.container.name"], attribute: "k8s.container.name", label: "k8s.container.name" },
    ],
  },
  {
    cimField: "cmdb_environment",
    destinationAttribute: "cmdb.environment",
    valueType: "string",
    sources: [
      { path: ["attributes", "deployment.environment"], attribute: "deployment.environment", label: "deployment.environment" },
      { path: ["attributes", "environment"], attribute: "environment", label: "environment" },
      { path: ["attributes", "resource.ed.tag"], attribute: "resource.ed.tag", label: "resource.ed.tag" },
    ],
  },
  {
    cimField: "cmdb_owner",
    destinationAttribute: "cmdb.owner",
    valueType: "string",
    sources: [
      { path: ["attributes", "user.name"], attribute: "user.name", label: "user.name" },
      { path: ["attributes", "resource.owner"], attribute: "resource.owner", label: "resource.owner" },
      { path: ["attributes", "service.owner"], attribute: "service.owner", label: "service.owner" },
      { path: ["attributes", "team.name"], attribute: "team.name", label: "team.name" },
    ],
  },
  {
    cimField: "cmdb_location",
    destinationAttribute: "cmdb.location",
    valueType: "string",
    sources: [
      { path: ["attributes", "cloud.region"], attribute: "cloud.region", label: "cloud.region" },
      { path: ["attributes", "observer.geo.city_name"], attribute: "observer.geo.city_name", label: "observer.geo.city_name" },
      { path: ["attributes", "observer.geo.region_name"], attribute: "observer.geo.region_name", label: "observer.geo.region_name" },
      { path: ["attributes", "observer.geo.country_name"], attribute: "observer.geo.country_name", label: "observer.geo.country_name" },
    ],
  },
];

const FIELD_PREFERENCES = {
  normalized_cim: {
    _time: ['timestamp', '@timestamp'],
    src_ip: ['source.ip', 'client.ip', 'net.host.ip'],
    src_port: ['source.port', 'client.port'],
    src_user: ['user.name', 'source.user', 'client.user'],
    dest_ip: ['destination.ip', 'target.ip'],
    dest_port: ['destination.port', 'target.port'],
    dest_user: ['destination.user', 'target.user'],
    severity: ['severity', 'log.level'],
    signature: ['event.class_name', 'event.type'],
    category: ['event.category'],
    action: ['event.action', 'event.status'],
    message: ['message', 'body'],
  },
  normalized_ocsf: {
    'ocsf.event.time': ['event.time', 'timestamp', '@timestamp'],
    'ocsf.event.class_name': ['event.class_name', 'event.category'],
    'ocsf.event.type': ['event.type', 'record.type'],
    'ocsf.event.category': ['event.category'],
    'ocsf.event.status': ['event.status', 'status'],
    'ocsf.severity': ['severity', 'log.level'],
    'ocsf.message': ['message', 'body'],
    'ocsf.actor.user.name': ['user.name', 'source.user'],
    'ocsf.actor.user.id': ['user.id', 'source.user.id'],
    'ocsf.actor.user.domain': ['user.domain', 'source.user.domain'],
    'ocsf.target.user.name': ['destination.user', 'target.user.name'],
    'ocsf.target.user.id': ['destination.user.id', 'target.user.id'],
    'ocsf.src.ip': ['source.ip', 'client.address', 'net.host.ip'],
    'ocsf.src.port': ['source.port', 'client.port'],
    'ocsf.dst.ip': ['destination.ip', 'target.ip'],
    'ocsf.dst.port': ['destination.port', 'target.port'],
    'ocsf.process.name': ['process.name', 'service.name'],
    'ocsf.process.id': ['process.pid', 'process.id'],
  },
  normalized: {
    cmdb_ci: ['host.name', 'observer.name', 'service.name'],
    cmdb_application: ['service.name', 'app.name'],
    cmdb_environment: ['deployment.environment', 'environment', 'resource.ed.tag'],
    cmdb_owner: ['service.owner', 'resource.owner', 'user.name', 'team.name'],
    cmdb_location: ['cloud.region', 'observer.geo.city_name', 'observer.geo.region_name'],
  },
  normalized_elastic: {},
  normalized_servicenow: {},
  __default: {
    severity: ['severity', 'log.level'],
    message: ['message', 'body'],
  },
};

const ELASTIC_MAPPING_PATH = "/data/otel_to_elastic_mapping.json";
let elasticFieldRulesCache = null;
const SERVICENOW_MAPPING_PATH = "/data/otel_to_servicenow_generic_mappings.json";
let serviceNowFieldRulesCache = null;
let serviceNowCustomFieldRules = null;

async function loadElasticFieldRules() {
  if (elasticFieldRulesCache) {
    return elasticFieldRulesCache;
  }
  try {
    const response = await fetch(ELASTIC_MAPPING_PATH, { cache: 'no-cache' });
    if (!response.ok) {
      throw new Error(`fetch ${ELASTIC_MAPPING_PATH}: ${response.status}`);
    }
    const raw = await response.json();
    const map = new Map();
    raw.forEach((entry) => {
      const otelKey = entry?.otel_key?.trim();
      const elasticField = entry?.elastic_field?.trim();
      if (!otelKey || !elasticField || elasticField.includes('*')) {
        return;
      }
      const destination = elasticField.startsWith('elastic.') ? elasticField : `elastic.${elasticField}`;
      const rule = map.get(destination) || {
        cimField: elasticField,
        destinationAttribute: destination,
        valueType: 'string',
        sources: [],
      };
      rule.sources.push({
        path: ['attributes', otelKey],
        attribute: otelKey,
        label: otelKey,
      });
      map.set(destination, rule);
    });
    elasticFieldRulesCache = Array.from(map.values());
    applyPreferencesFromRules(elasticFieldRulesCache, "normalized_elastic");
    if (elasticFieldRulesCache.length === 0) {
      console.warn('Elastic mapping file returned no usable rows.');
    }
    return elasticFieldRulesCache;
  } catch (err) {
    console.error('loadElasticFieldRules', err);
    elasticFieldRulesCache = [];
    return elasticFieldRulesCache;
  }
}

async function loadServiceNowFieldRules() {
  if (serviceNowFieldRulesCache) {
    return serviceNowFieldRulesCache;
  }
  try {
    const response = await fetch(SERVICENOW_MAPPING_PATH, { cache: 'no-cache' });
    if (!response.ok) {
      throw new Error(`fetch ${SERVICENOW_MAPPING_PATH}: ${response.status}`);
    }
    const raw = await response.json();
    const map = new Map();
    raw.forEach((entry) => {
      const otelKey = entry?.otel_key?.trim();
      const servicenowField = entry?.servicenow_field?.trim();
      if (!otelKey || !servicenowField) {
        return;
      }
      const normalizedTarget = servicenowField.replace(/\s+/g, '_');
      const destination = normalizedTarget.startsWith('servicenow.')
        ? normalizedTarget
        : `servicenow.${normalizedTarget}`;
      const rule = map.get(destination) || {
        cimField: servicenowField,
        destinationAttribute: destination,
        valueType: 'string',
        sources: [],
      };
      if (!rule.sources.some((src) => src.attribute === otelKey)) {
        rule.sources.push({
          path: ['attributes', otelKey],
          attribute: otelKey,
          label: otelKey,
        });
      }
      map.set(destination, rule);
    });
    serviceNowFieldRulesCache = Array.from(map.values());
    applyPreferencesFromRules(serviceNowFieldRulesCache, "normalized_servicenow");
    if (serviceNowFieldRulesCache.length === 0) {
      console.warn('ServiceNow mapping file returned no usable rows.');
    }
    return serviceNowFieldRulesCache;
  } catch (err) {
    console.error('loadServiceNowFieldRules', err);
    serviceNowFieldRulesCache = [];
    return serviceNowFieldRulesCache;
  }
}

function buildServiceNowRulesFromPairs(pairs) {
  const map = new Map();
  pairs.forEach((entry) => {
    const otelKey = entry?.otel_key?.trim();
    const target = entry?.servicenow_field?.trim();
    if (!otelKey || !target) {
      return;
    }
    const normalizedTarget = target.replace(/\s+/g, '_');
    const destination = normalizedTarget.startsWith('servicenow.')
      ? normalizedTarget
      : `servicenow.${normalizedTarget}`;
    const rule = map.get(destination) || {
      cimField: target,
      destinationAttribute: destination,
      valueType: 'string',
      sources: [],
    };
    if (!rule.sources.some((src) => src.attribute === otelKey)) {
      rule.sources.push({
        path: ['attributes', otelKey],
        attribute: otelKey,
        label: otelKey,
      });
    }
    map.set(destination, rule);
  });
  const rules = Array.from(map.values());
  applyPreferencesFromRules(rules, 'normalized_servicenow');
  return rules;
}

async function handleServiceNowUpload(file) {
  try {
    const text = await readFileAsText(file);
    const ext = file.name.split('.').pop()?.toLowerCase() || '';
    let entries;
    if (ext === 'json') {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        entries = parsed;
      } else if (Array.isArray(parsed?.rows)) {
        entries = parsed.rows;
      } else {
        throw new Error('Invalid JSON structure for ServiceNow dictionary.');
      }
    } else {
      entries = parseCsv(text);
    }
    const normalized = normalizeServiceNowEntries(entries);
    if (!normalized.length) {
      throw new Error('No valid mappings found in the uploaded dictionary.');
    }
    serviceNowCustomFieldRules = buildServiceNowRulesFromPairs(normalized);
    alert(`Loaded ServiceNow dictionary from ${file.name} with ${normalized.length} mappings.`);
  } catch (err) {
    console.error('handleServiceNowUpload', err);
    alert(`Unable to load ServiceNow dictionary: ${err.message || err}`);
    serviceNowCustomFieldRules = null;
  }
}


const OCSF_FIELD_RULES = [
  {
    cimField: "ocsf.event.time",
    destinationAttribute: "ocsf.event.time",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.time"], attribute: "event.time", label: "event.time" },
      { path: ["attributes", "@timestamp"], attribute: "@timestamp", label: "@timestamp" },
      { path: ["attributes", "timestamp"], attribute: "timestamp", label: "timestamp" },
    ],
  },
  {
    cimField: "ocsf.event.class_name",
    destinationAttribute: "ocsf.event.class_name",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.class_name"], attribute: "event.class_name", label: "event.class_name" },
      { path: ["attributes", "event.category"], attribute: "event.category", label: "event.category" },
    ],
  },
  {
    cimField: "ocsf.event.type",
    destinationAttribute: "ocsf.event.type",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.type"], attribute: "event.type", label: "event.type" },
      { path: ["attributes", "record.type"], attribute: "record.type", label: "record.type" },
    ],
  },
  {
    cimField: "ocsf.event.category",
    destinationAttribute: "ocsf.event.category",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.category"], attribute: "event.category", label: "event.category" },
      { path: ["attributes", "log.type"], attribute: "log.type", label: "log.type" },
    ],
  },
  {
    cimField: "ocsf.event.status",
    destinationAttribute: "ocsf.event.status",
    valueType: "string",
    sources: [
      { path: ["attributes", "event.status"], attribute: "event.status", label: "event.status" },
      { path: ["attributes", "status"], attribute: "status", label: "status" },
    ],
  },
  {
    cimField: "ocsf.severity",
    destinationAttribute: "ocsf.severity",
    valueType: "string",
    sources: [
      { path: ["attributes", "severity"], attribute: "severity", label: "severity" },
      { path: ["attributes", "log.level"], attribute: "log.level", label: "log.level" },
    ],
  },
  {
    cimField: "ocsf.message",
    destinationAttribute: "ocsf.message",
    valueType: "string",
    sources: [
      { path: ["attributes", "message"], attribute: "message", label: "message" },
      { path: ["attributes", "body"], attribute: "body", label: "body" },
    ],
  },
  {
    cimField: "ocsf.actor.user.name",
    destinationAttribute: "ocsf.actor.user.name",
    valueType: "string",
    sources: [
      { path: ["attributes", "user.name"], attribute: "user.name", label: "user.name" },
      { path: ["attributes", "source.user"], attribute: "source.user", label: "source.user" },
      { path: ["attributes", "actor.user.name"], attribute: "actor.user.name", label: "actor.user.name" },
    ],
  },
  {
    cimField: "ocsf.actor.user.id",
    destinationAttribute: "ocsf.actor.user.id",
    valueType: "string",
    sources: [
      { path: ["attributes", "user.id"], attribute: "user.id", label: "user.id" },
      { path: ["attributes", "source.user.id"], attribute: "source.user.id", label: "source.user.id" },
    ],
  },
  {
    cimField: "ocsf.actor.user.domain",
    destinationAttribute: "ocsf.actor.user.domain",
    valueType: "string",
    sources: [
      { path: ["attributes", "user.domain"], attribute: "user.domain", label: "user.domain" },
      { path: ["attributes", "source.user.domain"], attribute: "source.user.domain", label: "source.user.domain" },
    ],
  },
  {
    cimField: "ocsf.target.user.name",
    destinationAttribute: "ocsf.target.user.name",
    valueType: "string",
    sources: [
      { path: ["attributes", "destination.user"], attribute: "destination.user", label: "destination.user" },
      { path: ["attributes", "target.user.name"], attribute: "target.user.name", label: "target.user.name" },
    ],
  },
  {
    cimField: "ocsf.target.user.id",
    destinationAttribute: "ocsf.target.user.id",
    valueType: "string",
    sources: [
      { path: ["attributes", "destination.user.id"], attribute: "destination.user.id", label: "destination.user.id" },
      { path: ["attributes", "target.user.id"], attribute: "target.user.id", label: "target.user.id" },
    ],
  },
  {
    cimField: "ocsf.src.ip",
    destinationAttribute: "ocsf.src.ip",
    valueType: "string",
    sources: [
      { path: ["attributes", "source.ip"], attribute: "source.ip", label: "source.ip" },
      { path: ["attributes", "client.address"], attribute: "client.address", label: "client.address" },
      { path: ["attributes", "net.host.ip"], attribute: "net.host.ip", label: "net.host.ip" },
    ],
  },
  {
    cimField: "ocsf.src.port",
    destinationAttribute: "ocsf.src.port",
    valueType: "number",
    sources: [
      { path: ["attributes", "source.port"], attribute: "source.port", label: "source.port" },
      { path: ["attributes", "client.port"], attribute: "client.port", label: "client.port" },
    ],
  },
  {
    cimField: "ocsf.dst.ip",
    destinationAttribute: "ocsf.dst.ip",
    valueType: "string",
    sources: [
      { path: ["attributes", "destination.ip"], attribute: "destination.ip", label: "destination.ip" },
      { path: ["attributes", "target.ip"], attribute: "target.ip", label: "target.ip" },
    ],
  },
  {
    cimField: "ocsf.dst.port",
    destinationAttribute: "ocsf.dst.port",
    valueType: "number",
    sources: [
      { path: ["attributes", "destination.port"], attribute: "destination.port", label: "destination.port" },
      { path: ["attributes", "target.port"], attribute: "target.port", label: "target.port" },
    ],
  },
  {
    cimField: "ocsf.process.name",
    destinationAttribute: "ocsf.process.name",
    valueType: "string",
    sources: [
      { path: ["attributes", "process.name"], attribute: "process.name", label: "process.name" },
      { path: ["attributes", "service.name"], attribute: "service.name", label: "service.name" },
    ],
  },
  {
    cimField: "ocsf.process.id",
    destinationAttribute: "ocsf.process.id",
    valueType: "string",
    sources: [
      { path: ["attributes", "process.pid"], attribute: "process.pid", label: "process.pid" },
      { path: ["attributes", "process.id"], attribute: "process.id", label: "process.id" },
    ],
  },
  {
    cimField: "ocsf.network.direction",
    destinationAttribute: "ocsf.network.direction",
    valueType: "string",
    sources: [
      { path: ["attributes", "network.direction"], attribute: "network.direction", label: "network.direction" },
    ],
  },
];

const CIM_PIPELINE_METADATA = {
  ocsf: {
    title: "OCSF to Splunk CIM Collector Config",
    nodeName: "cim_ocsf",
    processorName: "Splunk CIM Normalize",
    processorId: "SplunkCIMTransformOCSF01",
    descriptionWithTitle: (title, statements) =>
      `Generated Splunk CIM mapping for "${title}" with ${statements}.`,
    descriptionWithoutTitle: (statements) =>
      `Generated Splunk CIM mapping from current OCSF attributes with ${statements}.`,
  },
  normalized: {
    title: "Normalization to CMDB Collector Config",
    nodeName: "cmdb_normalized",
    processorName: "CMDB Field Normalize",
    processorId: "CMDBTransform01",
    descriptionWithTitle: (title, statements) =>
      `Generated CMDB key/value mapping for "${title}" with ${statements}.`,
    descriptionWithoutTitle: (statements) =>
      `Generated CMDB key/value mapping from normalized attributes with ${statements}.`,
  },
  normalized_cim: {
    title: "OTel to Splunk CIM Collector Config",
    nodeName: "cim_otel",
    processorName: "OTel CIM Normalize",
    processorId: "SplunkCIMTransformOTel01",
    descriptionWithTitle: (title, statements) =>
      `Generated Splunk CIM mapping for normalized data "${title}" with ${statements}.`,
    descriptionWithoutTitle: (statements) =>
      `Generated Splunk CIM mapping from OTel-normalized attributes with ${statements}.`,
  },
  normalized_ocsf: {
    title: "OTel to OCSF Collector Config",
    nodeName: "ocsf_normalized",
    processorName: "OCSF Normalize",
    processorId: "OCSFTransformOTel01",
    descriptionWithTitle: (title, statements) =>
      `Generated OCSF mapping for normalized data "${title}" with ${statements}.`,
    descriptionWithoutTitle: (statements) =>
      `Generated OCSF mapping from OTel-normalized attributes with ${statements}.`,
  },
  normalized_elastic: {
    title: "OTel to Elastic Collector Config",
    nodeName: "elastic_normalized",
    processorName: "Elastic Normalize",
    processorId: "ElasticTransformOTel01",
    descriptionWithTitle: (title, statements) =>
      `Generated Elastic mapping for normalized data "${title}" with ${statements}.`,
    descriptionWithoutTitle: (statements) =>
      `Generated Elastic mapping from OTel-normalized attributes with ${statements}.`,
  },
  normalized_servicenow: {
    title: "OTel to ServiceNow Collector Config",
    nodeName: "servicenow_normalized",
    processorName: "ServiceNow Normalize",
    processorId: "ServiceNowTransformOTel01",
    descriptionWithTitle: (title, statements) =>
      `Generated ServiceNow mapping for normalized data "${title}" with ${statements}.`,
    descriptionWithoutTitle: (statements) =>
      `Generated ServiceNow mapping from OTel-normalized attributes with ${statements}.`,
  },
};

const DEFAULT_CIM_SECTION_TITLE = CIM_PIPELINE_METADATA.ocsf.title;

const MAPPING_DIALOG_METADATA = {
  ocsf: {
    title: "Splunk CIM Field Mapping",
    description: "Review how the selected attributes align with Splunk's Common Information Model.",
    fieldLabel: "Splunk CIM Field",
    noDataMessage: "No OCSF records are available to build the mapping.",
    noRowsMessage: "No Splunk CIM fields could be mapped from the current records.",
  },
  normalized: {
    title: "CMDB Field Mapping",
    description: "Review how the normalized attributes align with CMDB key/value fields.",
    fieldLabel: "CMDB Field",
    noDataMessage: "No normalization data is available to build the mapping.",
    noRowsMessage: "No CMDB fields could be mapped from the current statements.",
  },
  normalized_cim: {
    title: "Splunk CIM Field Mapping",
    description: "Review how the OTel-normalized attributes align with Splunk's Common Information Model.",
    fieldLabel: "Splunk CIM Field",
    noDataMessage: "No OTel-normalized data is available to build the mapping.",
    noRowsMessage: "No Splunk CIM fields could be mapped from the normalized data.",
  },
  normalized_ocsf: {
    title: "OCSF Field Mapping",
    description: "Review how the OTel-normalized attributes align with OCSF fields.",
    fieldLabel: "OCSF Field",
    noDataMessage: "No OTel-normalized data is available to build the OCSF mapping.",
    noRowsMessage: "No OCSF fields could be mapped from the normalized data.",
  },
  normalized_elastic: {
    title: "Elastic Field Mapping",
    description: "Review how the OTel-normalized attributes align with Elastic (ECS/APM) fields.",
    fieldLabel: "Elastic Field",
    noDataMessage: "No OTel-normalized data is available to build the Elastic mapping.",
    noRowsMessage: "No Elastic fields could be mapped from the normalized data.",
  },
  normalized_servicenow: {
    title: "ServiceNow Field Mapping",
    description: "Review how the OTel-normalized attributes align with ServiceNow fields.",
    fieldLabel: "ServiceNow Field",
    noDataMessage: "No OTel-normalized data is available to build the ServiceNow mapping.",
    noRowsMessage: "No ServiceNow fields could be mapped from the normalized data.",
  },
};

const HANDFUL_SAMPLE_PAYLOAD = `Oct 20 21:35:15 linux-host kernel: [1234.567890] sd 0:0:0:0: [sda] tag#10 FAILED Result: hostbyte=DID_OK driverbyte=DRIVER_OK
172.31.5.88 - - [20/Oct/2025:21:35:16 -0500] "GET /images/logo.png HTTP/1.1" 200 8921 "-" "Googlebot/2.1 (+http://www.google.com/bot.html)"
10/20/2025 09:35:18 PM WINSERVER01 Microsoft-Windows-Security-Auditing 4624 An account was successfully logged on. User: JohnD
Oct 20 21:35:19 CDT Router1 %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up
2025-10-20 21:35:20 CDT [2048]: LOG: duration: 452.123 ms statement: SELECT * FROM orders WHERE customer_id = 98765;
2025-10-20T21:35:21.000Z app-service [INFO] Worker process 5 started listening on port 8080
{ "eventTime": "2025-10-20T21:35:22Z", "eventName": "StopInstances", "userIdentity": { "userName": "cli-user-admin" }, "eventSource": "ec2.amazonaws.com" }
2025/10/20 21:35:23 [crit] 3456#0: *123 connect() to 127.0.0.1:8081 failed (111: Connection refused) while connecting to upstream
Oct 20 21:35:24 firewall01 DENY policy-violation proto=TCP src=10.1.2.3 dst=203.0.113.1 sport=54321 dport=23 rule=TELNET-BLOCK
Oct 20 21:35:25 server-prod sshd[7890]: Failed password for invalid user ftpuser from 198.51.100.5 port 22 ssh2`;

async function loadDetectors() {
  try {
    const res = await fetch("/api/detectors");
    if (!res.ok) {
      throw new Error(`fetch detectors: ${res.status}`);
    }
    const detectorData = await res.json();
    const previousSelection = state.selectedDetector?.name;
    state.detectors = detectorData;
    state.selectedDetector = previousSelection
      ? state.detectors.find((detector) => detector.name === previousSelection) || null
      : null;
    renderDetectorNames();
    renderDetectorPattern(state.selectedDetector);
  } catch (err) {
    console.error(err);
    if (elements.detectorList) {
      elements.detectorList.innerHTML = `<li class="error">Unable to load detectors</li>`;
    }
  }
}

async function loadFieldExtractors() {
  if (state.fieldExtractorsLoaded) {
    return state.fieldExtractorsByType;
  }
  try {
    const res = await fetch("/api/field-extractors");
    if (!res.ok) {
      throw new Error(`fetch field extractors: ${res.status}`);
    }
    const extractorData = await res.json();
    const grouped = {};
    extractorData.forEach((item) => {
      const logType = item?.logType;
      if (!logType) {
        return;
      }
      if (!grouped[logType]) {
        grouped[logType] = [];
      }
      grouped[logType].push({
        field: item.field,
        method: item.method,
        expression: item.expression,
        alias: item.alias,
      });
    });
    Object.keys(grouped).forEach((key) => {
      grouped[key].sort((a, b) => a.field.localeCompare(b.field));
    });
    state.fieldExtractorsByType = grouped;
    state.fieldExtractorsLoaded = true;
    return grouped;
  } catch (err) {
    console.error("load field extractors", err);
    state.fieldExtractorsByType = {};
    state.fieldExtractorsLoaded = false;
    return {};
  }
}

function showHeroActions() {
  elements.heroActions?.classList.remove("hidden");
}

function renderDetectorNames() {
  if (!elements.detectorList) {
    return;
  }
  elements.detectorList.innerHTML = "";
  if (!state.detectors.length) {
    const li = document.createElement("li");
    li.textContent = "No detectors registered yet.";
    elements.detectorList.appendChild(li);
    return;
  }
  state.detectors.forEach((detector) => {
    const li = document.createElement("li");
    li.textContent = detector.name;
    li.tabIndex = 0;
    li.setAttribute("role", "button");
    if (state.selectedDetector?.name === detector.name) {
      li.classList.add("active");
    }
    const selectDetector = () => handleDetectorSelection(detector);
    li.addEventListener("click", selectDetector);
    li.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectDetector();
      }
    });
    elements.detectorList.appendChild(li);
  });
}

function handleDetectorSelection(detector) {
  state.selectedDetector = detector;
  renderDetectorNames();
  renderDetectorPattern(detector);
  if (elements.detectorsDialog?.open) {
    elements.detectorsDialog.close();
  }
  showDetectorPatternDialog(detector);
}

function detectorPatternText(detector) {
  if (!detector) {
    return "";
  }
  return detector.pattern?.trim() || detector.patternKey || "Pattern not provided.";
}

function detectorDescriptionText(detector) {
  if (!detector) {
    return "";
  }
  return detector.description || `Regex used to recognize ${detector.name}.`;
}

function renderPrettyPattern(element, text) {
  if (!element) {
    return;
  }
  if (text && text.trim().length) {
    element.textContent = text;
    element.classList.remove("hidden");
  } else {
    element.textContent = "";
    element.classList.add("hidden");
  }
}

function renderRegexBreakdown(wrapper, body, entries) {
  if (!wrapper || !body) {
    return;
  }
  body.innerHTML = "";
  if (!entries?.length) {
    wrapper.classList.add("hidden");
    return;
  }
  entries.forEach((entry) => {
    const row = document.createElement("tr");
    const partCell = document.createElement("td");
    partCell.textContent = entry.part || "";
    partCell.style.fontFamily = '"JetBrains Mono", "SFMono-Regular", Consolas, monospace';
    const meaningCell = document.createElement("td");
    meaningCell.textContent = entry.meaning || "";
    row.appendChild(partCell);
    row.appendChild(meaningCell);
    body.appendChild(row);
  });
  wrapper.classList.remove("hidden");
}

function renderDetectorPattern(detector) {
  const container = elements.detectorPatternContainer;
  const label = elements.detectorPatternLabel;
  const description = elements.detectorPatternDescription;
  const display = elements.detectorPatternDisplay;
  if (!container || !label || !display) {
    return;
  }
  if (!detector) {
    container.classList.add("hidden");
    label.textContent = "";
    if (description) {
      description.textContent = "";
    }
    display.textContent = "";
    renderPrettyPattern(elements.detectorPatternPretty, "");
    renderRegexBreakdown(elements.detectorPatternBreakdown, elements.detectorPatternBreakdownBody, null);
    return;
  }
  const patternText = detectorPatternText(detector);
  label.textContent = `Pattern for ${detector.name}`;
  if (description) {
    description.textContent = detectorDescriptionText(detector);
  }
  display.textContent = patternText;
  renderPrettyPattern(elements.detectorPatternPretty, detector.prettyPattern);
  renderRegexBreakdown(elements.detectorPatternBreakdown, elements.detectorPatternBreakdownBody, detector.regexBreakdown);
  container.classList.remove("hidden");
}

function showDetectorPatternDialog(detector) {
  const dialog = elements.detectorPatternDialog;
  const label = elements.detectorPatternDialogLabel;
  const description = elements.detectorPatternDialogDescription;
  const display = elements.detectorPatternDialogDisplay;
  if (!dialog || !detector || !label || !display) {
    return;
  }
  label.textContent = detector.name;
  if (description) {
    description.textContent = detectorDescriptionText(detector);
  }
  display.textContent = detectorPatternText(detector);
  renderPrettyPattern(elements.detectorPatternDialogPretty, detector.prettyPattern);
  renderRegexBreakdown(
    elements.detectorPatternDialogBreakdown,
    elements.detectorPatternDialogBreakdownBody,
    detector.regexBreakdown,
  );
  try {
    if (dialog.open) {
      dialog.close();
    }
    dialog.showModal();
  } catch (err) {
    console.error("show detector pattern dialog", err);
  }
}

function renderDetectorsTable() {
  if (!elements.detectorsTableBody) {
    return;
  }
  elements.detectorsTableBody.innerHTML = "";
  if (!state.detectors.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 2;
    cell.textContent = "No detector metadata is available.";
    row.appendChild(cell);
    elements.detectorsTableBody.appendChild(row);
    return;
  }
  state.detectors.forEach((detector) => {
    const row = document.createElement("tr");
    row.tabIndex = 0;
    row.setAttribute("role", "button");
    const onActivate = () => handleDetectorSelection(detector);
    row.addEventListener("click", onActivate);
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onActivate();
      }
    });
    const nameCell = document.createElement("td");
    nameCell.textContent = detector.name;
    const patternCell = document.createElement("td");
    patternCell.textContent = detector.pattern || detector.patternKey || "";
    row.appendChild(nameCell);
    row.appendChild(patternCell);
    elements.detectorsTableBody.appendChild(row);
  });
}

function renderAnalysis({ title, summary, analysis }) {
  state.currentAnalysis = { title, summary, analysis };
  state.typePatterns = analysis?.typePatterns || {};
  state.selectedType = null;
  state.columnWidths = { ...DEFAULT_COLUMN_WIDTHS };
  state.sortColumn = null;
  state.sortDirection = null;
  state.fieldOrigins = analysis?.fieldOrigins || {};
  elements.analysisTitle.textContent = title;
  elements.analysisSummary.textContent = summary;
  if (elements.otelVersionValue) {
    elements.otelVersionValue.textContent = analysis?.otelVersion || elements.otelVersionValue.textContent;
  }
  clearTypePatternDisplay();
  renderTypeList(analysis.detectedTypes);
  renderFieldCatalog(analysis.fieldCatalog);
  renderMetrics(analysis.metricHints);
  state.recordSelections = {};
  state.hiddenColumns = new Set();
  renderRecords(analysis.records, analysis.fieldCatalog);
  renderOCSFRecords(analysis.ocsfRecords);
  renderNotes(analysis.notes);
  state.cimPipeline = null;
  state.cimMappingResult = null;
  renderPipeline(analysis.pipeline, analysis.ocsfPipeline);
  renderSplunkCimPipeline(null);

  elements.introCard.classList.add("hidden");
  elements.analysisView.classList.remove("hidden");
  showHeroActions();
}

function renderMapperExplorerRows() {
  if (!elements.mapperExplorerTableBody) {
    return;
  }
  elements.mapperExplorerTableBody.innerHTML = "";
  if (!state.detectors.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 2;
    cell.textContent = "No detectors available.";
    row.appendChild(cell);
    elements.mapperExplorerTableBody.appendChild(row);
    return;
  }
  state.detectors.forEach((detector) => {
    const row = document.createElement("tr");
    const detectorCell = document.createElement("td");
    const linkButton = document.createElement("button");
    linkButton.type = "button";
    linkButton.className = "button button--link";
    linkButton.textContent = detector.name || "(unnamed detector)";
    linkButton.addEventListener("click", () => {
      showMapperExplorerFieldDetails(detector);
    });
    detectorCell.appendChild(linkButton);
    row.appendChild(detectorCell);

    const typeCell = document.createElement("td");
    typeCell.textContent = detector.type || "";
    row.appendChild(typeCell);
    elements.mapperExplorerTableBody.appendChild(row);
  });
}

async function showMapperExplorerDialog() {
  if (!elements.mapperExplorerDialog) {
    return;
  }
  if (!state.detectors.length) {
    try {
      await loadDetectors();
    } catch (err) {
      console.error("load detectors for mapper explorer", err);
    }
  }
  if (!state.fieldExtractorsLoaded) {
    await loadFieldExtractors();
  }
  renderMapperExplorerRows();
  try {
    elements.mapperExplorerDialog.showModal();
  } catch (err) {
    console.error("show mapper explorer dialog", err);
  }
}

function renderMapperExplorerFieldRows(logType) {
  const body = elements.mapperExplorerFieldTableBody;
  if (!body) {
    return;
  }
  body.innerHTML = "";
  const list = (state.fieldExtractorsByType && state.fieldExtractorsByType[logType]) || [];
  if (!list.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 3;
    cell.textContent = "No field extractors defined for this log type.";
    row.appendChild(cell);
    body.appendChild(row);
    return;
  }
  list.forEach((item) => {
    const row = document.createElement("tr");
    const fieldCell = document.createElement("td");
    fieldCell.textContent = item.field || "";
    row.appendChild(fieldCell);

    const methodCell = document.createElement("td");
    methodCell.textContent = item.method || "";
    row.appendChild(methodCell);

    const exprCell = document.createElement("td");
    exprCell.textContent = item.expression || "";
    row.appendChild(exprCell);

    body.appendChild(row);
  });
}

async function showMapperExplorerFieldDetails(detector) {
  if (!detector || !elements.mapperExplorerPatternDialog) {
    return;
  }
  if (!state.fieldExtractorsLoaded) {
    await loadFieldExtractors();
  }
  if (elements.mapperExplorerPatternTitle) {
    elements.mapperExplorerPatternTitle.textContent = detector.name || "(unnamed detector)";
  }
  if (elements.mapperExplorerPatternSubtitle) {
    elements.mapperExplorerPatternSubtitle.textContent = detector.type
      ? `Log Type: ${detector.type}`
      : "Log type unknown.";
  }
  renderMapperExplorerFieldRows(detector.type);
  try {
    elements.mapperExplorerPatternDialog.showModal();
  } catch (err) {
    console.error("show mapper explorer field dialog", err);
  }
}

function renderTypeList(types) {
  elements.typeList.innerHTML = "";
  if (!types?.length) {
    const li = document.createElement("li");
    li.textContent = "unknown";
    elements.typeList.appendChild(li);
    clearTypePatternDisplay();
    return;
  }
  types.forEach((type) => {
    const li = document.createElement("li");
    li.dataset.type = type;
    li.tabIndex = 0;
    li.setAttribute("role", "button");
    li.textContent = type;
    if (state.selectedType === type) {
      li.classList.add("active");
    }
    li.addEventListener("click", () => selectLogType(type));
    li.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectLogType(type);
      }
    });
    elements.typeList.appendChild(li);
  });
  updateTypeListActiveState();
}

function selectLogType(type) {
  if (!type) {
    return;
  }
  if (state.selectedType === type) {
    clearTypePatternDisplay();
    return;
  }
  state.selectedType = type;
  updateTypeListActiveState();
  updateTypePatternDisplay();
}

function updateTypeListActiveState() {
  if (!elements.typeList) {
    return;
  }
  const items = elements.typeList.querySelectorAll("li");
  items.forEach((item) => {
    item.classList.toggle("active", item.dataset.type === state.selectedType);
  });
}

function updateTypePatternDisplay() {
  if (!elements.typePatternContainer || !elements.typePatternLabel || !elements.typePatternDisplay) {
    return;
  }
  const type = state.selectedType;
  if (!type) {
    clearTypePatternDisplay();
    return;
  }
  const patterns = state.typePatterns?.[type];
  elements.typePatternLabel.textContent = `Regex for ${type}`;
  if (!patterns || !patterns.length) {
    elements.typePatternDisplay.textContent = "No regex available for this detector.";
  } else {
    elements.typePatternDisplay.textContent = patterns.join("\n\n");
  }
  elements.typePatternContainer.classList.remove("hidden");
  elements.typePatternDisplay.scrollTop = 0;
}

function clearTypePatternDisplay() {
  if (!elements.typePatternContainer || !elements.typePatternLabel || !elements.typePatternDisplay) {
    return;
  }
  state.selectedType = null;
  updateTypeListActiveState();
  elements.typePatternContainer.classList.add("hidden");
  elements.typePatternLabel.textContent = "";
  elements.typePatternDisplay.textContent = "";
}

function getRecordKey(record, index) {
  if (!record) {
    return `row-${index}`;
  }
  if (record.raw) {
    return `raw:${record.raw}`;
  }
  if (record.attributes?.id) {
    return `attr-id:${record.attributes.id}`;
  }
  return `${record.type || "row"}-${index}`;
}

function updateSortButton(button, columnKey) {
  if (!button) {
    return;
  }
  const isSorted = state.sortColumn === columnKey && state.sortDirection;
  button.classList.toggle("is-active", Boolean(isSorted));
  let indicator = "↕";
  if (isSorted) {
    indicator = state.sortDirection === "asc" ? "▲" : "▼";
  }
  button.textContent = indicator;
  button.setAttribute("aria-pressed", isSorted ? "true" : "false");
}

function toggleSort(columnKey) {
  if (!columnKey) {
    return;
  }
  if (state.sortColumn === columnKey) {
    if (state.sortDirection === "asc") {
      state.sortDirection = "desc";
    } else if (state.sortDirection === "desc") {
      state.sortColumn = null;
      state.sortDirection = null;
    } else {
      state.sortDirection = "asc";
    }
  } else {
    state.sortColumn = columnKey;
    state.sortDirection = "asc";
  }

  const analysis = state.currentAnalysis?.analysis;
  if (analysis?.records) {
    renderRecords(analysis.records, analysis.fieldCatalog);
  }
}

function sortRecordEntries(entries, columns) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return entries || [];
  }
  const { sortColumn, sortDirection } = state;
  if (!sortColumn || !sortDirection) {
    return entries.slice();
  }
  const column = columns.find((col) => col.key === sortColumn);
  if (!column) {
    return entries.slice();
  }
  const direction = sortDirection === "asc" ? 1 : -1;
  const sorted = entries.slice().sort((a, b) => {
    const comparison = compareRecords(a, b, column);
    if (comparison !== 0) {
      return comparison * direction;
    }
    return a.index - b.index;
  });
  return sorted;
}

function compareRecords(entryA, entryB, column) {
  const aValue = getColumnValue(entryA.record, column);
  const bValue = getColumnValue(entryB.record, column);
  const result = compareValues(aValue, bValue, column.key);
  return result;
}

function getColumnValue(record, column) {
  if (!record || !column) {
    return "";
  }
  switch (column.key) {
    case "type":
      return record.type || "";
    case "timestamp":
      return record.timestamp || "";
    case "raw":
      return record.raw || "";
    case "severity":
      return record.severity || "";
    case "body":
      return record.body || record.raw || "";
    default:
      if (column.attribute) {
        return record.attributes?.[column.attribute] ?? "";
      }
      if (record.attributes && Object.prototype.hasOwnProperty.call(record.attributes, column.key)) {
        return record.attributes[column.key];
      }
      return record[column.key] ?? "";
  }
}

function compareValues(a, b, key) {
  if (a == null && b == null) {
    return 0;
  }
  if (a == null) {
    return -1;
  }
  if (b == null) {
    return 1;
  }

  const valueA = typeof a === "string" ? a : String(a);
  const valueB = typeof b === "string" ? b : String(b);

  if (shouldTreatAsDate(key, valueA, valueB)) {
    const timeA = Date.parse(valueA);
    const timeB = Date.parse(valueB);
    if (!Number.isNaN(timeA) && !Number.isNaN(timeB)) {
      return timeA - timeB;
    }
  }

  const trimmedA = valueA.trim();
  const trimmedB = valueB.trim();
  const numA = trimmedA === "" ? Number.NaN : Number(trimmedA);
  const numB = trimmedB === "" ? Number.NaN : Number(trimmedB);
  if (!Number.isNaN(numA) && !Number.isNaN(numB)) {
    if (numA === numB) {
      return 0;
    }
    return numA < numB ? -1 : 1;
  }

  return valueA.localeCompare(valueB, undefined, { sensitivity: "base" });
}

function shouldTreatAsDate(columnKey, valueA, valueB) {
  if (columnKey === "timestamp") {
    return true;
  }
  if (columnKey && /time|date/i.test(columnKey)) {
    return true;
  }
  return /\d{4}-\d{2}-\d{2}T/.test(valueA) || /\d{4}-\d{2}-\d{2}T/.test(valueB);
}

function getCurrentAttributeColumns() {
  const analysis = state.currentAnalysis?.analysis;
  if (!analysis) {
    return [];
  }
  const catalog = analysis.fieldCatalog || [];
  return catalog.filter((field) => {
    if (!field) {
      return false;
    }
    const lowered = field.toLowerCase();
    if (RESERVED_ATTRIBUTE_KEYS.has(lowered)) {
      return false;
    }
    if (lowered === "message") {
      return false;
    }
    return true;
  });
}


function renderFieldCatalog(fields) {
  elements.fieldCatalog.innerHTML = "";
  if (!fields?.length) {
    const span = document.createElement("span");
    span.textContent = "No structured fields detected yet.";
    elements.fieldCatalog.appendChild(span);
    return;
  }
  fields.forEach((field) => {
    const span = document.createElement("span");
    span.textContent = field;
    elements.fieldCatalog.appendChild(span);
  });
}

function renderMetrics(metrics) {
  elements.metricList.innerHTML = "";
  if (!metrics?.length) {
    const empty = document.createElement("p");
    empty.textContent = "No metric opportunities detected.";
    empty.classList.add("panel__subheader");
    elements.metricList.appendChild(empty);
    return;
  }
  metrics.forEach((metric) => {
    const card = document.createElement("article");
    card.className = "metric-card";
    card.innerHTML = `
      <h4>${metric.name}</h4>
      <p>${metric.description}</p>
      <p class="metric-card__footer">
        Type: ${metric.type}${metric.unit ? ` • Unit: ${metric.unit}` : ""}<br />
        Scope: ${metric.forType}${formatAttributes(metric.attributes)}
      </p>
    `;
    elements.metricList.appendChild(card);
  });
}

function formatAttributes(attrs) {
  if (!attrs || !Object.keys(attrs).length) {
    return "";
  }
  const parts = Object.entries(attrs)
    .map(([k, v]) => `${k}=${v}`)
    .join(", ");
  return parts ? ` • Labels: ${parts}` : "";
}

function truncateText(value, limit) {
  if (typeof value !== "string" || !limit || limit <= 0) {
    return value;
  }
  const chars = Array.from(value);
  if (chars.length <= limit) {
    return value;
  }
  if (limit === 1) {
    return "…";
  }
  return `${chars.slice(0, limit - 1).join("")}…`;
}

function flattenLogLine(value) {
  if (typeof value !== "string") {
    return value;
  }
  let flattened = value.replace(/[\r\n]+/g, " ");
  flattened = flattened.replace(/\\r\\n|\\r|\\n/g, " ");
  flattened = flattened.replace(/\s{2,}/g, " ");
  return flattened.trim();
}

function normalizeDisplayValue(value) {
  if (value == null) {
    return "—";
  }
  if (typeof value === "string") {
    const flattened = flattenLogLine(value);
    return flattened || "—";
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return flattenLogLine(String(value));
}

function createCellPreview(content, options = {}) {
  const { fullText, className } = options;
  const wrapper = document.createElement("span");
  wrapper.className = "cell-truncate";
  if (className) {
    wrapper.classList.add(className);
  }
  const inner = document.createElement("span");
  inner.className = "cell-truncate__content";

  const appendNode = content instanceof Node;
  if (appendNode) {
    inner.appendChild(content);
  } else {
    inner.textContent = normalizeDisplayValue(content);
  }

  const tooltipText = normalizeDisplayValue(fullText ?? (appendNode ? content?.textContent : content));
  wrapper.dataset.fullText = tooltipText;
  wrapper.title = tooltipText;
  wrapper.appendChild(inner);

  if (!appendNode) {
    wrapper.updatePreview = (nextValue) => {
      const value = normalizeDisplayValue(nextValue);
      inner.textContent = value;
      wrapper.dataset.fullText = value;
      wrapper.title = value;
    };
  }

  return wrapper;
}

function computeColumnCharWidth(records, accessor, label) {
  const headerLength = label ? label.length : 0;
  let maxChars = Math.max(headerLength, 0);
  records.forEach((record) => {
    const value = typeof accessor === "function" ? accessor(record) : record?.[accessor];
    const normalized = normalizeDisplayValue(value);
    if (normalized.length > maxChars) {
      maxChars = normalized.length;
    }
  });
  return maxChars;
}

function applyCharWidth(element, chars) {
  if (!element || !Number.isFinite(chars) || chars <= 0) {
    return;
  }
  const widthChars = Math.min(Math.max(chars + 2, 8), 80);
  const value = `${widthChars}ch`;
  element.style.width = value;
  element.style.minWidth = value;
}

function renderRecords(records, catalog = []) {
  elements.recordTable.innerHTML = "";
  if (!elements.recordHeader) {
    return;
  }
  elements.recordHeader.innerHTML = "";

  const allAttributeColumns = (catalog || [])
    .filter((name) => name && !RESERVED_ATTRIBUTE_KEYS.has(name.toLowerCase()));

  state.hiddenColumns = new Set(
    [...state.hiddenColumns].filter((name) => allAttributeColumns.includes(name))
  );

  const attributeColumns = allAttributeColumns.filter((name) => !state.hiddenColumns.has(name));

  const baseColumns = [
    {
      label: "Type",
      key: "type",
      widthChars: computeColumnCharWidth(records, (record) => record.type || "unknown", "Type"),
      renderCell: (cell, record) => {
        const pill = document.createElement("span");
        pill.className = "pill";
        pill.textContent = record.type || "unknown";
        const preview = createCellPreview(pill, { fullText: record.type || "unknown" });
        cell.appendChild(preview);
      },
    },
    {
      label: "Timestamp",
      key: "timestamp",
      widthChars: computeColumnCharWidth(records, (record) => record.timestamp, "Timestamp"),
      renderCell: (cell, record) => {
        const preview = createCellPreview(record.timestamp || "—");
        cell.appendChild(preview);
      },
    },
    {
      label: "Original Message",
      key: "raw",
      renderCell: (cell, record) => {
        const value = flattenLogLine(record.raw || "—");
        const preview = createCellPreview(value);
        cell.appendChild(preview);
        cell.classList.add("column--message");
      },
    },
    {
      label: "Severity",
      key: "severity",
      renderCell: (cell, record) => {
        const preview = createCellPreview(record.severity || "—");
        cell.appendChild(preview);
      },
    },
    {
      label: "Body",
      key: "body",
      renderCell: (cell, record) => {
        const value = flattenLogLine(record.body || record.raw || "—");
        const preview = createCellPreview(value);
        cell.appendChild(preview);
        if (record.body || record.raw) {
          const copyButton = document.createElement("button");
          copyButton.type = "button";
          copyButton.className = "cell-copy-button";
          copyButton.title = "Copy full body text";
          copyButton.textContent = "Copy";
          copyButton.addEventListener("click", () => {
            copyTextSnippet(record.body || record.raw || "", copyButton);
          });
          cell.appendChild(copyButton);
        }
        cell.classList.add("column--message", "column--body");
      },
    },
  ];

  const columns = [
    ...baseColumns,
    ...attributeColumns.map((name) => ({
      label: name,
      key: name,
      attribute: name,
    })),
  ];

  columns.forEach((col) => {
    const th = document.createElement("th");
    th.dataset.columnKey = col.key;
    const wrapper = document.createElement("div");
    wrapper.className = "header-cell";
    const title = document.createElement("span");
    title.textContent = col.label;
    wrapper.appendChild(title);
    const actionGroup = document.createElement("span");
    actionGroup.className = "header-actions";
    const sortButton = document.createElement("button");
    sortButton.type = "button";
    sortButton.className = "header-sort";
    sortButton.title = `Sort by ${col.label}`;
    sortButton.setAttribute("aria-label", `Sort by ${col.label}`);
    sortButton.addEventListener("click", () => toggleSort(col.key));
    updateSortButton(sortButton, col.key);
    actionGroup.appendChild(sortButton);
    if (col.attribute) {
      const hideButton = document.createElement("button");
      hideButton.type = "button";
      hideButton.className = "header-hide";
      hideButton.textContent = "×";
      hideButton.title = `Hide ${col.attribute}`;
      hideButton.addEventListener("click", () => {
        state.hiddenColumns.add(col.attribute);
        renderRecords(records, catalog);
      });
      actionGroup.appendChild(hideButton);
    }
    wrapper.appendChild(actionGroup);
    th.appendChild(wrapper);

    const resizer = document.createElement("span");
    resizer.className = "column-resizer";
    resizer.tabIndex = 0;
    resizer.setAttribute("role", "separator");
    resizer.setAttribute("aria-orientation", "vertical");
    resizer.setAttribute("aria-label", `Resize ${col.label} column`);
    resizer.addEventListener("mousedown", (event) => startColumnResize(event, col.key));
    resizer.addEventListener(
      "touchstart",
      (event) => startColumnResize(event, col.key),
      { passive: false }
    );
    resizer.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") {
        return;
      }
      const selector = getColumnSelector(col.key);
      const headerCell = selector
        ? elements.recordHeader?.querySelector(`th${selector}`)
        : null;
      if (!headerCell) {
        return;
      }
      event.preventDefault();
      const direction = event.key === "ArrowLeft" ? -1 : 1;
      const step = event.shiftKey ? 40 : 16;
      const currentWidth =
        state.columnWidths[col.key] || headerCell.getBoundingClientRect().width;
      const nextWidth = Math.max(MIN_COLUMN_WIDTH, Math.round(currentWidth + direction * step));
      setColumnWidth(col.key, nextWidth, true);
    });
    resizer.addEventListener("dblclick", (event) => {
      event.preventDefault();
      event.stopPropagation();
      clearColumnWidth(col.key);
    });
    if (col.widthChars) {
      applyCharWidth(th, col.widthChars);
    }
    th.appendChild(resizer);
    elements.recordHeader.appendChild(th);
  });

  const visibleColumnCount = columns.length;

  if (!records?.length) {
    applyStoredColumnWidths();
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = visibleColumnCount || 1;
    cell.textContent = "No records to display.";
    row.appendChild(cell);
    elements.recordTable.appendChild(row);
    return;
  }

  const recordEntries = records.map((record, index) => ({ record, index, key: getRecordKey(record, index) }));
  const sortedEntries = sortRecordEntries(recordEntries, columns);

  sortedEntries.forEach(({ record, key: recordKey }) => {
    const row = document.createElement("tr");

    baseColumns.forEach((col) => {
      const cell = document.createElement("td");
      cell.dataset.columnKey = col.key;
      col.renderCell(cell, record);
      if (col.widthChars) {
        applyCharWidth(cell, col.widthChars);
      }
      row.appendChild(cell);
    });

    const attrKeys = Object.keys(record.attributes || {})
      .filter((key) => {
        if (!key) return false;
        const lowered = key.toLowerCase();
        if (RESERVED_ATTRIBUTE_KEYS.has(lowered)) return false;
        if (lowered === "message") return false;
        return true;
      })
      .sort();

    if (!state.recordSelections[recordKey]) {
      state.recordSelections[recordKey] = {};
    }

    attributeColumns.forEach((name) => {
      const rowSelections = state.recordSelections[recordKey];
      const defaultKey = record.attributes?.hasOwnProperty(name) && attrKeys.includes(name) ? name : "";
      if (!attrKeys.includes(rowSelections[name] || "")) {
        rowSelections[name] = defaultKey;
      }
      const selectedKey = rowSelections[name];

      const cell = document.createElement("td");
      cell.dataset.columnKey = name;
      const select = document.createElement("select");
      select.className = "record-select";

      const placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = "Select field";
      select.appendChild(placeholder);

      attrKeys.forEach((key) => {
        const option = document.createElement("option");
        option.value = key;
        const rawValue = record.attributes?.[key];
        const valueString = rawValue == null ? "" : String(rawValue);
        const truncated = valueString.length > 40 ? `${valueString.slice(0, 40)}…` : valueString;
        option.textContent = truncated ? `${key} (${truncated})` : key;
        option.title = valueString ? `${key}: ${valueString}` : key;
        select.appendChild(option);
      });

      select.value = selectedKey && attrKeys.includes(selectedKey) ? selectedKey : "";

      const initialValue = select.value ? record.attributes?.[select.value] ?? "—" : "—";
      const valueDisplay = createCellPreview(initialValue, { className: "record-value" });
      valueDisplay.classList.add("record-value");

      select.addEventListener("change", (event) => {
        const choice = event.target.value;
        state.recordSelections[recordKey][name] = choice;
        const nextValue = choice ? record.attributes?.[choice] ?? "—" : "—";
        valueDisplay.updatePreview?.(nextValue);
      });

      cell.appendChild(select);
      cell.appendChild(valueDisplay);
      row.appendChild(cell);
    });

    elements.recordTable.appendChild(row);
  });

  applyStoredColumnWidths();
  updateHiddenColumnsUI(allAttributeColumns, records, catalog);
}

function renderOCSFRecords(records = []) {
  if (!elements.ocsfRecordHeader || !elements.ocsfRecordTable) {
    return;
  }
  elements.ocsfRecordHeader.innerHTML = "";
  elements.ocsfRecordTable.innerHTML = "";

  if (!Array.isArray(records) || records.length === 0) {
    if (elements.ocsfRecordsToggle && elements.ocsfRecordsContent) {
      elements.ocsfRecordsToggle.setAttribute("aria-expanded", "false");
      elements.ocsfRecordsContent.classList.add("hidden");
    }
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.textContent = "No OCSF records available.";
    cell.colSpan = 6;
    row.appendChild(cell);
    elements.ocsfRecordTable.appendChild(row);
    return;
  }

  if (elements.ocsfRecordsToggle && elements.ocsfRecordsContent) {
    const expanded = elements.ocsfRecordsToggle.getAttribute("aria-expanded") === "true";
    if (expanded) {
      elements.ocsfRecordsContent.classList.remove("hidden");
    } else {
      elements.ocsfRecordsContent.classList.add("hidden");
    }
  }

  const attributeKeys = new Set();
  records.forEach((record) => {
    if (!record?.attributes) {
      return;
    }
    Object.keys(record.attributes).forEach((key) => attributeKeys.add(key));
  });
  const attributeColumns = Array.from(attributeKeys).sort();

  const widthHints = {
    className: computeColumnCharWidth(records, (record) => record.className, "Class"),
    eventType: computeColumnCharWidth(records, (record) => record.eventType, "Event Type"),
    category: computeColumnCharWidth(records, (record) => record.category, "Category"),
    status: computeColumnCharWidth(records, (record) => record.status, "Status"),
  };

  const baseColumns = [
    {
      label: "Class",
      key: "className",
      widthChars: widthHints.className,
      render: (record) => createCellPreview(record.className || "—"),
    },
    {
      label: "Event Type",
      key: "eventType",
      widthChars: widthHints.eventType,
      render: (record) => createCellPreview(record.eventType || "—"),
    },
    {
      label: "Category",
      key: "category",
      widthChars: widthHints.category,
      render: (record) => createCellPreview(record.category || "—"),
    },
    {
      label: "Status",
      key: "status",
      widthChars: widthHints.status,
      render: (record) => createCellPreview(record.status || "—"),
    },
    { label: "Severity", key: "severity", render: (record) => createCellPreview(record.severity || "—") },
    { label: "Timestamp", key: "timestamp", render: (record) => createCellPreview(record.timestamp || "—") },
    {
      label: "Message",
      key: "message",
      render: (record) => {
        const preview = createCellPreview(flattenLogLine(record.message || "—"));
        preview.classList.add("column--message");
        return preview;
      },
    },
  ];

  const columns = [...baseColumns];
  attributeColumns.forEach((name) => {
    columns.push({
      label: name,
      key: `attr-${name}`,
      render: (record) => createCellPreview(record.attributes?.[name] ?? "—"),
    });
  });

  columns.forEach((col) => {
    const th = document.createElement("th");
    th.textContent = col.label;
    if (col.widthChars) {
      applyCharWidth(th, col.widthChars);
    }
    elements.ocsfRecordHeader.appendChild(th);
  });

  records.forEach((record) => {
    const row = document.createElement("tr");
    columns.forEach((col) => {
      const cell = document.createElement("td");
      const value = typeof col.render === "function" ? col.render(record) : record[col.key] || "—";
      if (value instanceof HTMLElement) {
        cell.appendChild(value);
      } else {
        cell.appendChild(createCellPreview(value));
      }
      if (col.widthChars) {
        applyCharWidth(cell, col.widthChars);
      }
      row.appendChild(cell);
    });
    elements.ocsfRecordTable.appendChild(row);
  });
}

function applyStoredColumnWidths() {
  if (!state.columnWidths || !elements.recordHeader) {
    return;
  }
  Object.entries(state.columnWidths).forEach(([key, width]) => {
    if (typeof width !== "number" || Number.isNaN(width)) {
      return;
    }
    setColumnWidth(key, width);
  });
}

function setColumnWidth(columnKey, width, persist = false) {
  if (!columnKey) {
    return;
  }
  const numericWidth = Math.max(MIN_COLUMN_WIDTH, Math.round(Number(width)));
  if (!Number.isFinite(numericWidth)) {
    return;
  }
  const selector = getColumnSelector(columnKey);
  if (!selector) {
    return;
  }
  const px = `${numericWidth}px`;
  const headerCell = elements.recordHeader?.querySelector(`th${selector}`);
  if (headerCell) {
    headerCell.style.width = px;
    headerCell.style.minWidth = px;
  }
  const bodyCells = elements.recordTable?.querySelectorAll(`td${selector}`);
  if (bodyCells?.length) {
    bodyCells.forEach((cell) => {
      cell.style.width = px;
      cell.style.minWidth = px;
      cell.style.maxWidth = px;
    });
  }
  if (persist) {
    state.columnWidths[columnKey] = numericWidth;
  }
}

function clearColumnWidth(columnKey) {
  if (!columnKey) {
    return;
  }
  const selector = getColumnSelector(columnKey);
  if (!selector) {
    return;
  }
  const headerCell = elements.recordHeader?.querySelector(`th${selector}`);
  if (headerCell) {
    headerCell.style.removeProperty("width");
    headerCell.style.removeProperty("min-width");
  }
  const bodyCells = elements.recordTable?.querySelectorAll(`td${selector}`);
  if (bodyCells?.length) {
    bodyCells.forEach((cell) => {
      cell.style.removeProperty("width");
      cell.style.removeProperty("min-width");
      cell.style.removeProperty("max-width");
    });
  }
  if (Object.prototype.hasOwnProperty.call(DEFAULT_COLUMN_WIDTHS, columnKey)) {
    setColumnWidth(columnKey, DEFAULT_COLUMN_WIDTHS[columnKey], true);
    return;
  }
  if (state.columnWidths) {
    delete state.columnWidths[columnKey];
  }
}

function startColumnResize(event, columnKey) {
  if (!columnKey) {
    return;
  }
  const isTouch = event.type === "touchstart";
  const point = isTouch ? event.touches?.[0]?.pageX : event.pageX;
  if (point == null) {
    return;
  }
  event.preventDefault();
  event.stopPropagation();

  const selector = getColumnSelector(columnKey);
  const headerCell = selector ? elements.recordHeader?.querySelector(`th${selector}`) : null;
  if (!headerCell) {
    return;
  }

  const initialWidth = state.columnWidths[columnKey] || headerCell.getBoundingClientRect().width;
  const startWidth = Math.max(MIN_COLUMN_WIDTH, Math.round(initialWidth));
  const startX = point;

  const handlePointerMove = (moveEvent) => {
    const currentPoint = moveEvent.type === "touchmove" ? moveEvent.touches?.[0]?.pageX : moveEvent.pageX;
    if (currentPoint == null) {
      return;
    }
    if (moveEvent.type === "touchmove") {
      moveEvent.preventDefault();
    }
    const delta = currentPoint - startX;
    const nextWidth = Math.max(MIN_COLUMN_WIDTH, startWidth + delta);
    setColumnWidth(columnKey, nextWidth, true);
  };

  function stopResize() {
    if (document.body) {
      document.body.classList.remove("is-resizing");
    }
    window.removeEventListener("mousemove", handlePointerMove);
    window.removeEventListener("mouseup", stopResize);
    window.removeEventListener("mouseleave", stopResize);
    window.removeEventListener("touchmove", handlePointerMove);
    window.removeEventListener("touchend", stopResize);
    window.removeEventListener("touchcancel", stopResize);
  }

  if (document.body) {
    document.body.classList.add("is-resizing");
  }
  window.addEventListener("mousemove", handlePointerMove);
  window.addEventListener("mouseup", stopResize);
  window.addEventListener("mouseleave", stopResize);
  window.addEventListener("touchmove", handlePointerMove, { passive: false });
  window.addEventListener("touchend", stopResize);
  window.addEventListener("touchcancel", stopResize);
}

function getColumnSelector(columnKey) {
  if (!columnKey) {
    return "";
  }
  let safeKey = columnKey;
  if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
    safeKey = CSS.escape(columnKey);
  } else {
    safeKey = columnKey
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/:/g, "\\:")
      .replace(/\./g, "\\.")
      .replace(/\[/g, "\\[")
      .replace(/\]/g, "\\]")
      .replace(/\s/g, "\\ ");
  }
  return `[data-column-key="${safeKey}"]`;
}

function updateHiddenColumnsUI(allAttributeColumns, records, catalog) {
  if (!elements.hiddenColumns) {
    return;
  }
  elements.hiddenColumns.innerHTML = "";
  const hiddenList = allAttributeColumns.filter((name) => state.hiddenColumns.has(name));
  if (!hiddenList.length) {
    const span = document.createElement("span");
    span.className = "hidden-columns__empty";
    span.textContent = "All attribute columns are visible.";
    elements.hiddenColumns.appendChild(span);
    return;
  }

  hiddenList.forEach((name) => {
    const badge = document.createElement("span");
    badge.className = "hidden-columns__badge";
    badge.textContent = name;
    const showButton = document.createElement("button");
    showButton.type = "button";
    showButton.className = "hidden-columns__show";
    showButton.textContent = "Show";
    showButton.addEventListener("click", () => {
      state.hiddenColumns.delete(name);
      renderRecords(records, catalog);
    });
    badge.appendChild(showButton);
    elements.hiddenColumns.appendChild(badge);
  });

  if (hiddenList.length > 1) {
    const showAll = document.createElement("button");
    showAll.type = "button";
    showAll.className = "button button--small button--secondary";
    showAll.textContent = "Show All";
    showAll.addEventListener("click", () => {
      state.hiddenColumns.clear();
      renderRecords(records, catalog);
    });
    elements.hiddenColumns.appendChild(showAll);
  }
}

function buildCsvFromAnalysis() {
  const current = state.currentAnalysis;
  const records = current?.analysis?.records;
  if (!Array.isArray(records) || !records.length) {
    return "";
  }

  const attributeColumns = getCurrentAttributeColumns();
  const headers = [
    "Type",
    "Timestamp",
    "Original Message",
    "Severity",
    "Body",
    ...attributeColumns,
  ];
  const csvRows = [headers.join(",")];

  records.forEach((record) => {
    const base = [
      escapeCsvValue(record.type ?? ""),
      escapeCsvValue(record.timestamp ?? ""),
      escapeCsvValue(record.raw ?? ""),
      escapeCsvValue(record.severity ?? ""),
      escapeCsvValue(record.body ?? ""),
    ];
    const attrs = attributeColumns.map((col) => escapeCsvValue(record.attributes?.[col] ?? ""));
    csvRows.push([...base, ...attrs].join(","));
  });

  return csvRows.join("\n");
}

function handleExportOcsfCsv() {
  const csv = buildOcsfCsvFromAnalysis();
  if (!csv) {
    alert("No OCSF data available to export.");
    return;
  }
  try {
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `ocsf-records-${Date.now()}.csv`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  } catch (err) {
    console.error("export ocsf csv", err);
    alert("Unable to export OCSF CSV: " + err.message);
  }
}

function buildOcsfCsvFromAnalysis() {
  const records = state.currentAnalysis?.analysis?.ocsfRecords;
  if (!Array.isArray(records) || !records.length) {
    return "";
  }

  const attributeKeys = new Set();
  records.forEach((record) => {
    if (!record?.attributes) {
      return;
    }
    Object.keys(record.attributes).forEach((key) => attributeKeys.add(key));
  });

  const attributeColumns = Array.from(attributeKeys).sort();
  const headers = [
    "Class",
    "Event Type",
    "Category",
    "Status",
    "Severity",
    "Timestamp",
    "Message",
    ...attributeColumns,
  ];
  const csvRows = [headers.join(",")];

  records.forEach((record) => {
    const base = [
      escapeCsvValue(record.className ?? ""),
      escapeCsvValue(record.eventType ?? ""),
      escapeCsvValue(record.category ?? ""),
      escapeCsvValue(record.status ?? ""),
      escapeCsvValue(record.severity ?? ""),
      escapeCsvValue(record.timestamp ?? ""),
      escapeCsvValue(record.message ?? ""),
    ];
    const attrs = attributeColumns.map((key) => escapeCsvValue(record.attributes?.[key] ?? ""));
    csvRows.push([...base, ...attrs].join(","));
  });

  return csvRows.join("\n");
}

function escapeCsvValue(value) {
  const stringValue = String(value ?? "");
  if (/[",\n]/.test(stringValue)) {
    return `"${stringValue.replace(/"/g, '""')}"`;
  }
  return stringValue;
}

function renderNotes(notes) {
  elements.notesList.innerHTML = "";
  if (!notes?.length) {
    const li = document.createElement("li");
    li.textContent = "No analyzer notes. Try feeding a different dataset to explore edge cases.";
    li.classList.add("panel__subheader");
    elements.notesList.appendChild(li);
    return;
  }
  notes.forEach((note) => {
    const li = document.createElement("li");
    li.textContent = note;
    elements.notesList.appendChild(li);
  });
}

function renderPipeline(pipeline, ocsfPipeline) {
  configureSinglePipeline({
    section: elements.pipelineSection,
    toggle: elements.pipelineToggle,
    content: elements.pipelineContent,
    description: elements.pipelineDescription,
    config: elements.pipelineConfig,
    copyButton: elements.copyPipeline,
    statementsButton: elements.copyPipelineStatements,
    extraButtons: [
      elements.mapNormalizedOcsf,
      elements.mapNormalizedCim,
      elements.mapElastic,
      elements.mapServiceNow,
      elements.mapCmdb,
    ],
    pipeline,
    emptyMessage:
      "Normalization config will appear once we detect log families that have a blueprint.",
    expandByDefault: true,
  });

  configureSinglePipeline({
    section: elements.ocsfSection,
    toggle: elements.ocsfToggle,
    content: elements.ocsfContent,
    description: elements.ocsfDescription,
    config: elements.ocsfConfig,
    copyButton: elements.copyOcsf,
    extraButtons: [elements.mapCim],
    pipeline: ocsfPipeline,
    emptyMessage: "OCSF config will appear once we detect supported datasets.",
  });
}

function configureSinglePipeline({
  section,
  toggle,
  content,
  description,
  config,
  copyButton,
  statementsButton,
  extraButtons = [],
  pipeline,
  emptyMessage,
  expandByDefault = false,
}) {
  if (!section || !toggle || !content || !config || !description) {
    return;
  }
  if (!pipeline || !pipeline.config) {
    section.classList.add("hidden");
    config.textContent = "";
    description.textContent = emptyMessage || "Config will appear once data is available.";
    if (copyButton) {
      copyButton.disabled = true;
      copyButton.setAttribute("aria-disabled", "true");
      copyButton.textContent = "Copy Config";
    }
    if (statementsButton) {
      statementsButton.disabled = true;
      statementsButton.setAttribute("aria-disabled", "true");
      statementsButton.textContent = "Copy Statements";
    }
    extraButtons.forEach((button) => {
      if (button) {
        button.disabled = true;
        button.setAttribute("aria-disabled", "true");
      }
    });
    content.classList.add("hidden");
    toggle.setAttribute("aria-expanded", "false");
    return;
  }

  section.classList.remove("hidden");
  config.textContent = pipeline.config;
  description.textContent = pipeline.description || "";
  if (copyButton) {
    copyButton.disabled = false;
    copyButton.removeAttribute("aria-disabled");
    copyButton.textContent = "Copy Config";
  }
  if (statementsButton) {
    statementsButton.disabled = false;
    statementsButton.removeAttribute("aria-disabled");
    statementsButton.textContent = "Copy Statements";
  }
  extraButtons.forEach((button) => {
    if (button) {
      button.disabled = false;
      button.removeAttribute("aria-disabled");
    }
  });
  if (expandByDefault) {
    content.classList.remove("hidden");
    toggle.setAttribute("aria-expanded", "true");
  } else {
    content.classList.add("hidden");
    toggle.setAttribute("aria-expanded", "false");
  }
}

function quoteYamlSingle(value) {
  return `'${String(value ?? "").replace(/'/g, "''")}'`;
}

function formatCollectorConfigYAML({ receiverIds = ["otlp"], processorName, processorId, statements }) {
  const lines = [
    "receivers:",
    "  otlp:",
    "    protocols:",
    "      grpc: {}",
    "      http: {}",
    "",
    "processors:",
    "  memory_limiter:",
    "    check_interval: 1s",
    "    limit_mib: 512",
    "  batch: {}",
    `  transform/${processorId}:`,
    "    error_mode: ignore",
    "    log_statements:",
    "      - context: log",
    "        statements:",
  ];
  if (Array.isArray(statements) && statements.length > 0) {
    statements.forEach((stmt) => {
      const trimmed = String(stmt ?? "").trim();
      if (!trimmed || trimmed.startsWith("//")) {
        return;
      }
      lines.push(`          - ${quoteYamlSingle(trimmed)}`);
    });
  } else {
    lines.push("          - 'set(attributes[\"pipeline.name\"], \"placeholder\")'");
  }
  lines.push(
    "",
    "exporters:",
    "  debug:",
    "    verbosity: detailed",
    "",
    "service:",
    "  pipelines:",
    "    logs:",
    `      receivers: [${receiverIds.join(", ")}]`,
    `      processors: [memory_limiter, transform/${processorId}, batch]`,
    "      exporters: [debug]",
  );
  return lines.join("\n");
}

function buildSplunkCimPipeline(appliedMappings = [], contextTitle = "", context = "ocsf") {
  if (!Array.isArray(appliedMappings) || appliedMappings.length === 0) {
    return null;
  }

  const meta = CIM_PIPELINE_METADATA[context] || CIM_PIPELINE_METADATA.ocsf;

  const statements = appliedMappings
    .map(({ rule, sourceAttribute }) => {
      if (!sourceAttribute) {
        return null;
      }
      const destination = rule.destinationAttribute || rule.cimField;
      const destExpr = `attributes["${destination}"]`;
      const sourceExpr = `attributes["${sourceAttribute}"]`;
      return `set(${destExpr}, ${sourceExpr}) where ${destExpr} == nil and ${sourceExpr} != nil`;
    })
    .filter(Boolean);

  if (statements.length === 0) {
    return null;
  }

  const config = formatCollectorConfigYAML({
    receiverIds: ["otlp"],
    processorName: meta.processorName,
    processorId: meta.processorId,
    statements,
  });

  const trimmedTitle = contextTitle ? contextTitle.trim() : "";
  const statementCount = statements.length;
  const statementLabel = statementCount === 1 ? "1 mapping statement" : `${statementCount} mapping statements`;
  const description = trimmedTitle
    ? meta.descriptionWithTitle(trimmedTitle, statementLabel)
    : meta.descriptionWithoutTitle(statementLabel);

  return {
    title: meta.title,
    description,
    config,
    context,
  };
}

function renderSplunkCimPipeline(pipeline) {
  if (
    !elements.cimSection ||
    !elements.cimToggle ||
    !elements.cimContent ||
    !elements.cimDescription ||
    !elements.cimConfig
  ) {
    return;
  }

  const labelText = pipeline?.title || DEFAULT_CIM_SECTION_TITLE;
  if (elements.cimToggleLabel) {
    elements.cimToggleLabel.textContent = labelText;
  }

  configureSinglePipeline({
    section: elements.cimSection,
    toggle: elements.cimToggle,
    content: elements.cimContent,
    description: elements.cimDescription,
    config: elements.cimConfig,
    copyButton: elements.copyCim,
    pipeline,
    emptyMessage: "Generate a mapping to preview the OTTL config.",
  });

  if (pipeline && elements.cimToggle && elements.cimContent) {
    elements.cimToggle.setAttribute("aria-expanded", "true");
    elements.cimContent.classList.remove("hidden");
  } else if (elements.cimContent) {
    elements.cimContent.classList.add("hidden");
  }
}

function copyConfigToClipboard(sourceElement, button) {
  if (!sourceElement?.textContent) {
    alert("There is no config to copy yet.");
    return;
  }
  const originalLabel = button?.textContent || "Copy Config";
  const targetButton = button;
  navigator.clipboard
    .writeText(sourceElement.textContent)
    .then(() => {
      if (!targetButton) {
        return;
      }
      targetButton.textContent = "Copied!";
      targetButton.disabled = true;
      setTimeout(() => {
        targetButton.textContent = originalLabel;
        targetButton.disabled = false;
      }, 1800);
    })
    .catch((err) => {
      console.error("copy config", err);
      alert("Unable to copy config to clipboard. Copy manually from the panel.");
    });
}

function copyStatementsToClipboard(configText, button) {
  const statements = extractOttlStatements(configText);
  if (!statements.length) {
    alert("There are no statements to copy yet.");
    return;
  }
  const originalLabel = button?.textContent || "Copy Statements";
  navigator.clipboard
    .writeText(statements.join("\n"))
    .then(() => {
      if (!button) {
        return;
      }
      button.textContent = "Copied!";
      button.disabled = true;
      setTimeout(() => {
        button.textContent = originalLabel;
        button.disabled = false;
      }, 1800);
    })
    .catch((err) => {
      console.error("copy statements", err);
      alert("Unable to copy statements. Copy manually from the panel.");
    });
}

function copyTextSnippet(text, button) {
  const value = typeof text === "string" ? text : "";
  if (!value) {
    alert("There is no body text to copy yet.");
    return;
  }
  const originalLabel = button?.textContent || "Copy";
  navigator.clipboard
    .writeText(value)
    .then(() => {
      if (!button) {
        return;
      }
      button.textContent = "Copied!";
      button.disabled = true;
      setTimeout(() => {
        button.textContent = originalLabel;
        button.disabled = false;
      }, 1500);
    })
    .catch((err) => {
      console.error("copy body text", err);
      alert("Unable to copy the full body text. Copy manually from the record details.");
    });
}

function extractOttlStatements(configText = "") {
  if (typeof configText !== "string" || !configText.trim()) {
    return [];
  }
  const marker = "statements: |";
  const markerIndex = configText.indexOf(marker);
  if (markerIndex !== -1) {
    const block = configText.slice(markerIndex + marker.length).split("\n");
    const statements = [];
    for (const line of block) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      if (trimmed.startsWith("//")) {
        statements.push(trimmed);
        continue;
      }
      if (!trimmed.startsWith("set(")) {
        if (/^[A-Za-z0-9"-]/.test(trimmed)) {
          break;
        }
        continue;
      }
      statements.push(trimmed);
    }
    return statements;
  }

  const block = configText.split("\n");
  const statements = [];
  for (const line of block) {
    const match = line.match(/^\s*-\s+'(.*)'\s*$/);
    const trimmed = match ? match[1].replace(/''/g, "'").trim() : line.trim();
    if (!trimmed) {
      continue;
    }
    if (trimmed.startsWith("set(")) {
      statements.push(trimmed);
    }
  }
  return statements;
}

function extractDestAttributeMappings(configText) {
  if (typeof configText !== "string" || !configText.trim()) {
    return [];
  }
  const regex = /set\(\s*attributes\["([^"]+)"\]\s*,\s*([\s\S]*?)\)\s+where/gi;
  const mappings = [];
  let match;
  while ((match = regex.exec(configText)) !== null) {
    const attribute = match[1]?.trim();
    if (!attribute) {
      continue;
    }
    const expression = match[2]?.trim() || "";
    mappings.push({ attribute, expression });
  }
  return mappings;
}

function extractAttributesFromPipelineConfig(configText) {
  return extractDestAttributeMappings(configText).map((item) => item.attribute);
}

function buildCimMappings({ records = [], attributes = [], statementMap = {}, fieldRules = [], context = "ocsf" } = {}) {
  const hasRecords = Array.isArray(records) && records.length > 0;
  const attributeList = Array.isArray(attributes) ? attributes : [];
  const attributeSet = new Set(attributeList);
  const hasAttributes = attributeSet.size > 0;
  const hasSources = hasRecords || hasAttributes;
  const rows = [];
  const appliedMappings = [];
  const statementLookup = statementMap && typeof statementMap === "object" ? { ...statementMap } : {};
  const alternatives = {};
  const sampleLookup = buildSampleLookup(records);

  fieldRules.forEach((rule) => {
    const attributeLabels = new Map();
    attributeList.forEach((attr) => attributeLabels.set(attr, attr));
    if (Array.isArray(rule.sources)) {
      rule.sources.forEach((source) => {
        const attr = source.attribute || source.label || source.path?.join('.') || '';
        if (!attr) {
          return;
        }
        const label = source.label || attr;
        attributeLabels.set(attr, label);
      });
    }
    Object.keys(statementLookup).forEach((attr) => {
      if (!attributeLabels.has(attr)) {
        attributeLabels.set(attr, attr);
      }
    });
    Object.keys(sampleLookup).forEach((attr) => {
      if (!attributeLabels.has(attr)) {
        attributeLabels.set(attr, attr);
      }
    });

    const optionOrder = [];
    const seen = new Set();
    const pushOption = (attr) => {
      if (!attr || seen.has(attr)) {
        return;
      }
      seen.add(attr);
      if (!attributeLabels.has(attr)) {
        attributeLabels.set(attr, attr);
      }
      optionOrder.push(attr);
    };

    if (Array.isArray(rule.sources)) {
      rule.sources.forEach((source) => {
        const attr = source.attribute || source.label || source.path?.join('.') || '';
        pushOption(attr);
      });
    }
    attributeList.forEach(pushOption);
    Object.keys(sampleLookup).forEach(pushOption);
    Object.keys(statementLookup).forEach(pushOption);

    const optionList = optionOrder
      .map((attr) => ({ attribute: attr, label: attributeLabels.get(attr) || attr }))
      .filter((opt) => opt.attribute);

    const preferences =
      (FIELD_PREFERENCES[context] && FIELD_PREFERENCES[context][rule.cimField]) ||
      (FIELD_PREFERENCES.__default && FIELD_PREFERENCES.__default[rule.cimField]) ||
      [];

    let selectedAttribute =
      preferences.find((pref) => optionList.some((opt) => opt.attribute === pref)) || '';

    if (!selectedAttribute) {
      const sampleCandidate = optionList.find((opt) => sampleLookup[opt.attribute] !== undefined);
      if (sampleCandidate) {
        selectedAttribute = sampleCandidate.attribute;
      }
    }
    if (!selectedAttribute) {
      const statementCandidate = optionList.find((opt) => statementLookup[opt.attribute]);
      if (statementCandidate) {
        selectedAttribute = statementCandidate.attribute;
      }
    }
    if (!selectedAttribute && optionList.length > 0) {
      selectedAttribute = optionList[0].attribute;
    }

    const selectedOption = optionList.find((opt) => opt.attribute === selectedAttribute) || null;
    const selectedLabel = selectedOption?.label || selectedAttribute || '—';
    const expression = selectedAttribute ? statementLookup[selectedAttribute] || null : null;

    let sampleValue;
    if (selectedAttribute && sampleLookup[selectedAttribute] !== undefined) {
      sampleValue = formatMappingValue(sampleLookup[selectedAttribute]);
    } else if (expression) {
      sampleValue = formatExpressionSnippet(expression);
    } else if (selectedAttribute) {
      sampleValue = `Attribute "${selectedLabel}" from statements`;
    } else if (optionList.length > 0) {
      sampleValue = 'Select an attribute from the normalization statements.';
    } else {
      sampleValue = 'Not available in current data';
    }

    const mappingIndex = appliedMappings.length;
    appliedMappings.push({
      rule,
      sourceAttribute: selectedAttribute || null,
    });

    rows.push({
      cimField: rule.cimField,
      sourceField: selectedLabel,
      sourceAttribute: selectedAttribute || '',
      sampleValue,
      available: Boolean(selectedAttribute),
      mappingIndex,
      expression,
    });

    if (optionList.length > 0) {
      alternatives[rule.cimField] = optionList;
    }
  });

  return {
    rows,
    hasSources,
    appliedMappings,
    context,
    rules: fieldRules,
    alternatives,
    statementMap: statementLookup,
    sampleLookup,
  };
}

function findFirstCimSource(records, sources) {
  for (const source of sources) {
    const value = findFirstValueForPath(records, source.path);
    if (value !== undefined) {
      const attribute = source.attribute || source.label || source.path.join(".");
      const displayName = source.label || attribute;
      return { value, attribute, displayName };
    }
  }
  return null;
}

function findFirstCimAttribute(attributeSet, sources) {
  for (const source of sources) {
    const key = source.attribute || source.label || source.path?.join(".") || "";
    if (key && attributeSet.has(key)) {
      return { attribute: key, displayName: source.label || key };
    }
  }
  return null;
}

function findFirstValueForPath(records, path) {
  for (const record of records) {
    const candidate = getValueFromPath(record, path);
    if (candidate === null || candidate === undefined) {
      continue;
    }
    if (typeof candidate === "string" && candidate.trim() === "") {
      continue;
    }
    return candidate;
  }
  return undefined;
}

function getValueFromPath(record, path) {
  return path.reduce((acc, segment) => {
    if (acc == null) {
      return undefined;
    }
    return acc[segment];
  }, record);
}

function formatMappingValue(value) {
  if (value === null || value === undefined) {
    return "—";
  }
  let stringValue;
  if (typeof value === "string") {
    stringValue = value;
  } else if (typeof value === "number" || typeof value === "boolean") {
    stringValue = String(value);
  } else {
    try {
      stringValue = JSON.stringify(value);
    } catch (err) {
      console.error("formatMappingValue", err);
      stringValue = String(value);
    }
  }
  const trimmed = stringValue.trim();
  if (trimmed.length > 120) {
    return `${trimmed.slice(0, 117)}…`;
  }
  return trimmed || stringValue;
}

function formatExpressionSnippet(expression) {
  if (!expression) {
    return "—";
  }
  const singleLine = expression.replace(/\s+/g, " ").trim();
  if (singleLine.length > 120) {
    return `${singleLine.slice(0, 117)}…`;
  }
  return singleLine;
}

function ensurePipelineVisible() {
  if (!elements.pipelineContent) {
    return;
  }
  elements.pipelineContent.classList.remove("hidden");
  if (elements.pipelineToggle) {
    elements.pipelineToggle.setAttribute("aria-expanded", "true");
  }
}

function buildSampleLookup(records = []) {
  const samples = {};
  if (!Array.isArray(records)) {
    return samples;
  }
  records.forEach((record) => {
    const attrs = record?.attributes;
    if (!attrs || typeof attrs !== "object") {
      return;
    }
    Object.entries(attrs).forEach(([key, rawValue]) => {
      if (samples[key] !== undefined) {
        return;
      }
      if (rawValue === null || rawValue === undefined) {
        return;
      }
      let value = rawValue;
      if (typeof value === "object") {
        try {
          value = JSON.stringify(value);
        } catch (err) {
          value = String(value);
        }
      }
      const stringValue = String(value).trim();
      if (!stringValue) {
        return;
      }
      samples[key] = value;
    });
  });
  return samples;
}

function applyPreferencesFromRules(rules, bucketName) {
  FIELD_PREFERENCES[bucketName] = {};
  const bucket = FIELD_PREFERENCES[bucketName];
  rules.forEach((rule) => {
    if (!rule?.cimField || !Array.isArray(rule.sources)) {
      return;
    }
    const list = bucket[rule.cimField] || [];
    rule.sources.forEach((src) => {
      if (src?.attribute && !list.includes(src.attribute)) {
        list.push(src.attribute);
      }
    });
    bucket[rule.cimField] = list;
  });
}

function parseCsv(text) {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  if (!lines.length) {
    return [];
  }
  const headers = parseCsvLine(lines[0]);
  const records = [];
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line || !line.trim()) {
      continue;
    }
    const values = parseCsvLine(line);
    const record = {};
    headers.forEach((header, idx) => {
      record[header] = values[idx] ?? '';
    });
    records.push(record);
  }
  return records;
}

function parseCsvLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (inQuotes) {
      if (char === '"') {
        if (line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += char;
      }
    } else if (char === '"') {
      inQuotes = true;
    } else if (char === ',') {
      result.push(current.trim());
      current = '';
    } else {
      current += char;
    }
  }
  result.push(current.trim());
  return result;
}

function normalizeServiceNowEntries(entries) {
  return entries
    .map((entry) => {
      const otel = (entry.otel_key || entry['OpenTelemetry Key'] || entry.OpenTelemetryKey || entry.OTelKey || '').trim();
      const target =
        (entry.servicenow_field || entry['ServiceNow Target (Table.Field)'] || entry.ServiceNowField || '').trim();
      if (!otel || !target) {
        return null;
      }
      return { otel_key: otel, servicenow_field: target };
    })
    .filter(Boolean);
}

function readFileAsText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error || new Error('Unable to read file'));
    reader.readAsText(file);
  });
}

function renderCimMappingTable(result) {
  if (!elements.cimTableBody) {
    return;
  }
  elements.cimTableBody.innerHTML = "";

  const context = result?.context || "ocsf";
  const meta = MAPPING_DIALOG_METADATA[context] || MAPPING_DIALOG_METADATA.ocsf;
  const sampleLookup = result?.sampleLookup || {};
  if (elements.serviceNowUploadContainer) {
    if (context === "normalized_servicenow") {
      elements.serviceNowUploadContainer.style.display = "flex";
    } else {
      elements.serviceNowUploadContainer.style.display = "none";
    }
  }
  const statementMap = result?.statementMap || {};
  const appliedMappings = Array.isArray(result?.appliedMappings) ? result.appliedMappings : [];

  if (elements.cimDialogTitle) {
    elements.cimDialogTitle.textContent = meta.title;
  }
  if (elements.cimDialogDescription) {
    elements.cimDialogDescription.textContent = meta.description;
  }
  if (elements.cimFieldHeader) {
    elements.cimFieldHeader.textContent = meta.fieldLabel;
  }

  const hasSources = !!result?.hasSources;
  const rows = Array.isArray(result?.rows) ? result.rows : [];
  const alternativesByField =
    result && typeof result.alternatives === "object" ? result.alternatives : {};

  if (!hasSources) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 2;
    cell.textContent = meta.noDataMessage || "No data is available to build the mapping.";
    row.appendChild(cell);
    elements.cimTableBody.appendChild(row);
    return;
  }

  if (!rows.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 3;
    cell.textContent = meta.noRowsMessage || "No mapping candidates were found for the current data.";
    row.appendChild(cell);
    elements.cimTableBody.appendChild(row);
    return;
  }

  rows.forEach((item) => {
    const row = document.createElement("tr");
    const cimCell = document.createElement("td");
    cimCell.textContent = item.cimField;

    const sourceCell = document.createElement("td");
    const optionList = Array.isArray(alternativesByField[item.cimField])
      ? alternativesByField[item.cimField]
      : null;
    const mappingEntry = appliedMappings[item.mappingIndex];
    let currentAttribute = item.sourceAttribute || mappingEntry?.sourceAttribute || "";
    let currentLabel = item.sourceField;
    if (optionList && optionList.length && currentAttribute) {
      const matched = optionList.find((opt) => opt.attribute === currentAttribute);
      if (matched) {
        currentLabel = matched.label;
      }
    }
    item.sourceField = currentLabel;

    const samplePreview = createCellPreview(item.sampleValue ?? "—", { className: "mapping-sample" });
    let selectElement = null;
    if (optionList && optionList.length > 0) {
      const select = document.createElement("select");
      select.className = "mapping-select";
      if (!currentAttribute) {
        const placeholder = document.createElement("option");
        placeholder.value = "";
        placeholder.textContent = "Select attribute";
        placeholder.disabled = true;
        placeholder.selected = true;
        select.appendChild(placeholder);
      }
      optionList.forEach((opt) => {
        const option = document.createElement("option");
        option.value = opt.attribute;
        option.textContent = opt.label;
        if (opt.attribute === currentAttribute) {
          option.selected = true;
        }
        select.appendChild(option);
      });
      if (select.value) {
        item.sourceAttribute = select.value;
        item.sourceField = optionList.find((opt) => opt.attribute === select.value)?.label || select.value;
        if (mappingEntry) {
          mappingEntry.sourceAttribute = select.value;
        }
        item.available = true;
      }
      select.addEventListener("change", () => {
        const nextAttribute = select.value;
        const selectedOption = optionList.find((opt) => opt.attribute === nextAttribute);
        const nextLabel = selectedOption?.label || nextAttribute;
        item.sourceField = nextLabel;
        item.sourceAttribute = nextAttribute;
        if (mappingEntry) {
          mappingEntry.sourceAttribute = nextAttribute || null;
        }
        const expression = nextAttribute ? statementMap[nextAttribute] : null;
        const sampleFromRecords = nextAttribute ? sampleLookup[nextAttribute] : undefined;
        const nextSample = sampleFromRecords !== undefined
          ? formatMappingValue(sampleFromRecords)
          : expression
          ? formatExpressionSnippet(expression)
          : nextAttribute
          ? `Attribute "${nextLabel}" from statements`
          : "Not mapped";
        item.sampleValue = nextSample;
        item.expression = expression || null;
        samplePreview.updatePreview?.(nextSample);
        item.available = Boolean(nextAttribute);
      });
      sourceCell.appendChild(select);
      selectElement = select;
    } else {
      sourceCell.textContent = currentLabel || "—";
    }

    const valueCell = document.createElement("td");
    valueCell.appendChild(samplePreview);

    if (!item.available && !selectElement) {
      sourceCell.textContent = "Not mapped";
      samplePreview.updatePreview?.("—");
    }

    row.appendChild(cimCell);
    row.appendChild(sourceCell);
    row.appendChild(valueCell);
    elements.cimTableBody.appendChild(row);
  });
}

elements.samplesButton?.addEventListener("click", async () => {
  if (!HANDFUL_SAMPLE_PAYLOAD) {
    return;
  }
  showHeroActions();
  try {
    elements.samplesButton.disabled = true;
    elements.samplesButton.textContent = "Loading…";
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload: HANDFUL_SAMPLE_PAYLOAD }),
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `analyze failed (${res.status})`);
    }
    const analysis = await res.json();
    state.activeSampleId = null;
    renderAnalysis({
      title: "Curated sample bundle",
      summary: "Mixed logs spanning kernel, HTTP, Windows, network, database, and JSON events.",
      analysis,
    });
  } catch (err) {
    console.error(err);
    alert("Sample load failed: " + err.message);
  } finally {
    elements.samplesButton.disabled = false;
    elements.samplesButton.textContent = "Use Samples";
  }
});

elements.heroSamplesButton?.addEventListener("click", () => {
  elements.samplesButton?.click();
});

elements.uploadToggle?.addEventListener("click", () => {
  elements.uploadTextarea.value = "";
  elements.uploadDialog.showModal();
  elements.uploadTextarea.focus();
  showHeroActions();
});

elements.heroUploadButton?.addEventListener("click", () => {
  elements.uploadToggle?.click();
});

elements.uploadClose?.addEventListener("click", () => {
  elements.uploadDialog.close();
});

elements.detectorsButton?.addEventListener("click", () => {
  if (!elements.detectorsDialog) {
    alert("Detector dialog is unavailable in this environment.");
    return;
  }
  renderDetectorsTable();
  try {
    if (elements.detectorsDialog.open) {
      elements.detectorsDialog.close();
    }
    elements.detectorsDialog.showModal();
  } catch (err) {
    console.error("show detectors dialog", err);
    alert("This browser does not support dialog windows.");
  }
});

elements.detectorsClose?.addEventListener("click", () => {
  elements.detectorsDialog?.close();
});

elements.detectorPatternClose?.addEventListener("click", () => {
  elements.detectorPatternDialog?.close();
});

elements.mapperExplorerButton?.addEventListener("click", () => {
  showMapperExplorerDialog();
});

elements.mapperExplorerClose?.addEventListener("click", () => {
  elements.mapperExplorerDialog?.close();
});

elements.mapperExplorerPatternClose?.addEventListener("click", () => {
  elements.mapperExplorerPatternDialog?.close();
});

elements.uploadDialog?.addEventListener("close", () => {
  elements.uploadSubmit.disabled = false;
});

elements.uploadDialog?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload = elements.uploadTextarea.value.trim();
  if (!payload) {
    alert("Paste a non-empty log snippet first.");
    return;
  }

  try {
    elements.uploadSubmit.disabled = true;
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload }),
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `analyze failed (${res.status})`);
    }
    const analysis = await res.json();
    renderAnalysis({
      title: "Ad-hoc snippet",
      summary: "Result of the pasted logs.",
      analysis,
    });
    elements.uploadDialog.close();
  } catch (err) {
    console.error(err);
    alert("Upload failed: " + err.message);
  } finally {
    elements.uploadSubmit.disabled = false;
  }
});

elements.copyPipeline?.addEventListener("click", () => copyConfigToClipboard(elements.pipelineConfig, elements.copyPipeline));
elements.copyPipelineStatements?.addEventListener("click", () =>
  copyStatementsToClipboard(elements.pipelineConfig?.textContent || "", elements.copyPipelineStatements),
);
elements.copyOcsf?.addEventListener("click", () => copyConfigToClipboard(elements.ocsfConfig, elements.copyOcsf));
elements.copyCim?.addEventListener("click", () => copyConfigToClipboard(elements.cimConfig, elements.copyCim));
elements.serviceNowUploadButton?.addEventListener("click", () => {
  elements.serviceNowUploadInput?.click();
});
elements.serviceNowUploadInput?.addEventListener("change", async (event) => {
  const file = event.target.files?.[0];
  if (!file) {
    return;
  }
  await handleServiceNowUpload(file);
  event.target.value = "";
});
elements.mapCim?.addEventListener("click", () => {
  const analysis = state.currentAnalysis?.analysis;
  const records = Array.isArray(analysis?.ocsfRecords) ? analysis.ocsfRecords : [];
  if (!records.length) {
    alert("Load a dataset with OCSF records before generating the mapping.");
    return;
  }
  const result = buildCimMappings({ records, fieldRules: OCSF_CIM_RULES, context: "ocsf" });
  state.cimMappingResult = result;
  renderCimMappingTable(result);
  if (!elements.cimDialog) {
    alert("Unable to open the mapping dialog in this environment.");
    return;
  }
  try {
    if (elements.cimDialog.open) {
      elements.cimDialog.close();
    }
    elements.cimDialog.showModal();
  } catch (err) {
    console.error("show CIM dialog", err);
    alert("This browser does not support dialog windows. View the mappings in a modern browser.");
  }
});
elements.mapNormalizedCim?.addEventListener("click", async () => {
  ensurePipelineVisible();
  const analysis = state.currentAnalysis?.analysis;
  const records = Array.isArray(analysis?.records) ? analysis.records : [];
  const pipelineConfig = analysis?.pipeline?.config ?? "";
  const mappings = pipelineConfig ? extractDestAttributeMappings(pipelineConfig) : [];
  const attributes = mappings.map((item) => item.attribute);
  const statementMap = Object.fromEntries(mappings.map((item) => [item.attribute, item.expression]));
  if (!attributes.length && !records.length) {
    alert("No OTel-normalized data is available to map. Generate statements or review the parsed records.");
    return;
  }
  const result = buildCimMappings({
    records,
    attributes,
    statementMap,
    fieldRules: OCSF_CIM_RULES,
    context: "normalized_cim",
  });
  state.cimMappingResult = result;
  renderCimMappingTable(result);
  if (!elements.cimDialog) {
    alert("Unable to open the mapping dialog in this environment.");
    return;
  }
  try {
    if (elements.cimDialog.open) {
      elements.cimDialog.close();
    }
    elements.cimDialog.showModal();
  } catch (err) {
    console.error("show CIM dialog", err);
    alert("This browser does not support dialog windows. View the mappings in a modern browser.");
  }
});
elements.mapElastic?.addEventListener("click", async () => {
  ensurePipelineVisible();
  const analysis = state.currentAnalysis?.analysis;
  const records = Array.isArray(analysis?.records) ? analysis.records : [];
  const pipelineConfig = analysis?.pipeline?.config ?? "";
  const mappings = pipelineConfig ? extractDestAttributeMappings(pipelineConfig) : [];
  const attributes = mappings.map((item) => item.attribute);
  const statementMap = Object.fromEntries(mappings.map((item) => [item.attribute, item.expression]));
  if (!attributes.length && !records.length) {
    alert("No OTel-normalized data is available to map. Generate statements or review the parsed records.");
    return;
  }
  const fieldRules = await loadElasticFieldRules();
  if (!fieldRules.length) {
    alert("Elastic mapping data is unavailable. Ensure otel_to_elastic_mapping.csv is accessible.");
    return;
  }
  const result = buildCimMappings({
    records,
    attributes,
    statementMap,
    fieldRules,
    context: "normalized_elastic",
  });
  state.cimMappingResult = result;
  renderCimMappingTable(result);
  if (!elements.cimDialog) {
    alert("Unable to open the mapping dialog in this environment.");
    return;
  }
  try {
    if (elements.cimDialog.open) {
      elements.cimDialog.close();
    }
    elements.cimDialog.showModal();
  } catch (err) {
    console.error("show Elastic dialog", err);
    alert("This browser does not support dialog windows. View the mappings in a modern browser.");
  }
});
elements.mapServiceNow?.addEventListener("click", async () => {
  ensurePipelineVisible();
  const analysis = state.currentAnalysis?.analysis;
  const records = Array.isArray(analysis?.records) ? analysis.records : [];
  const pipelineConfig = analysis?.pipeline?.config ?? "";
  const mappings = pipelineConfig ? extractDestAttributeMappings(pipelineConfig) : [];
  const attributes = mappings.map((item) => item.attribute);
  const statementMap = Object.fromEntries(mappings.map((item) => [item.attribute, item.expression]));
  if (!attributes.length && !records.length) {
    alert("No OTel-normalized data is available to map. Generate statements or review the parsed records.");
    return;
  }
  const fieldRules = serviceNowCustomFieldRules?.length
    ? serviceNowCustomFieldRules
    : await loadServiceNowFieldRules();
  if (!fieldRules.length) {
    alert("ServiceNow mapping data is unavailable. Ensure otel_to_servicenow_generic_mappings.csv is accessible.");
    return;
  }
  const result = buildCimMappings({
    records,
    attributes,
    statementMap,
    fieldRules,
    context: "normalized_servicenow",
  });
  state.cimMappingResult = result;
  renderCimMappingTable(result);
  if (!elements.cimDialog) {
    alert("Unable to open the mapping dialog in this environment.");
    return;
  }
  try {
    if (elements.cimDialog.open) {
      elements.cimDialog.close();
    }
    elements.cimDialog.showModal();
  } catch (err) {
    console.error("show ServiceNow dialog", err);
    alert("This browser does not support dialog windows. View the mappings in a modern browser.");
  }
});
elements.mapNormalizedOcsf?.addEventListener("click", () => {
  ensurePipelineVisible();
  const analysis = state.currentAnalysis?.analysis;
  const records = Array.isArray(analysis?.records) ? analysis.records : [];
  const pipelineConfig = analysis?.pipeline?.config ?? "";
  const mappings = pipelineConfig ? extractDestAttributeMappings(pipelineConfig) : [];
  const attributes = mappings.map((item) => item.attribute);
  const statementMap = Object.fromEntries(mappings.map((item) => [item.attribute, item.expression]));
  if (!attributes.length && !records.length) {
    alert("No OTel-normalized data is available to map. Generate statements or review the parsed records.");
    return;
  }
  const result = buildCimMappings({
    records,
    attributes,
    statementMap,
    fieldRules: OCSF_FIELD_RULES,
    context: "normalized_ocsf",
  });
  state.cimMappingResult = result;
  renderCimMappingTable(result);
  if (!elements.cimDialog) {
    alert("Unable to open the mapping dialog in this environment.");
    return;
  }
  try {
    if (elements.cimDialog.open) {
      elements.cimDialog.close();
    }
    elements.cimDialog.showModal();
  } catch (err) {
    console.error("show CIM dialog", err);
    alert("This browser does not support dialog windows. View the mappings in a modern browser.");
  }
});
elements.mapCmdb?.addEventListener("click", () => {
  ensurePipelineVisible();
  const analysis = state.currentAnalysis?.analysis;
  const pipelineConfig = analysis?.pipeline?.config ?? "";
  const mappings = pipelineConfig ? extractDestAttributeMappings(pipelineConfig) : [];
  const attributes = mappings.map((item) => item.attribute);
  const statementMap = Object.fromEntries(mappings.map((item) => [item.attribute, item.expression]));
  const records = Array.isArray(analysis?.records) ? analysis.records : [];
  if (!records.length && !attributes.length) {
    alert("No normalized data is available to map. Generate statements or review the parsed records.");
    return;
  }
  const result = buildCimMappings({
    records,
    attributes,
    statementMap,
    fieldRules: CMDB_FIELD_RULES,
    context: "normalized",
  });
  state.cimMappingResult = result;
  renderCimMappingTable(result);
  if (!elements.cimDialog) {
    alert("Unable to open the mapping dialog in this environment.");
    return;
  }
  try {
    if (elements.cimDialog.open) {
      elements.cimDialog.close();
    }
    elements.cimDialog.showModal();
  } catch (err) {
    console.error("show CIM dialog", err);
    alert("This browser does not support dialog windows. View the mappings in a modern browser.");
  }
});
elements.cimClose?.addEventListener("click", () => {
  elements.cimDialog?.close();
});
elements.cimDialog?.addEventListener("submit", (event) => {
  event.preventDefault();
  const mappingResult = state.cimMappingResult;
  if (!mappingResult || !mappingResult.hasSources) {
    alert("Generate the mapping after data is available.");
    return;
  }
  const pipeline = buildSplunkCimPipeline(
    mappingResult.appliedMappings,
    state.currentAnalysis?.title,
    mappingResult.context,
  );
  if (!pipeline) {
    let contextLabel = "data";
    if (mappingResult.context === "normalized") {
      contextLabel = "normalization statements";
    } else if (mappingResult.context === "normalized_cim") {
      contextLabel = "OTel-normalized attributes";
    } else if (mappingResult.context === "normalized_ocsf") {
      contextLabel = "OTel-normalized attributes";
    } else if (mappingResult.context === "normalized_elastic") {
      contextLabel = "OTel-normalized attributes";
    } else if (mappingResult.context === "normalized_servicenow") {
      contextLabel = "OTel-normalized attributes";
    } else if (mappingResult.context === "ocsf") {
      contextLabel = "OCSF records";
    }
    alert(`No mapping candidates were found using the ${contextLabel}.`);
    return;
  }
  state.cimPipeline = pipeline;
  renderSplunkCimPipeline(pipeline);
  elements.cimDialog?.close();
});
elements.exportCsvButton?.addEventListener("click", handleExportCsv);
elements.exportOcsfCsvButton?.addEventListener("click", handleExportOcsfCsv);

elements.pipelineToggle?.addEventListener("click", () => {
  const expanded = elements.pipelineToggle.getAttribute("aria-expanded") === "true";
  if (expanded) {
    elements.pipelineToggle.setAttribute("aria-expanded", "false");
    elements.pipelineContent.classList.add("hidden");
  } else {
    elements.pipelineToggle.setAttribute("aria-expanded", "true");
    elements.pipelineContent.classList.remove("hidden");
  }
});

elements.ocsfToggle?.addEventListener("click", () => {
  const expanded = elements.ocsfToggle.getAttribute("aria-expanded") === "true";
  if (expanded) {
    elements.ocsfToggle.setAttribute("aria-expanded", "false");
    elements.ocsfContent.classList.add("hidden");
  } else {
    elements.ocsfToggle.setAttribute("aria-expanded", "true");
    elements.ocsfContent.classList.remove("hidden");
  }
});

elements.cimToggle?.addEventListener("click", () => {
  const expanded = elements.cimToggle.getAttribute("aria-expanded") === "true";
  if (expanded) {
    elements.cimToggle.setAttribute("aria-expanded", "false");
    elements.cimContent.classList.add("hidden");
  } else {
    elements.cimToggle.setAttribute("aria-expanded", "true");
    elements.cimContent.classList.remove("hidden");
  }
});

elements.recordsToggle?.addEventListener("click", () => {
  const expanded = elements.recordsToggle.getAttribute("aria-expanded") === "true";
  if (expanded) {
    elements.recordsToggle.setAttribute("aria-expanded", "false");
    elements.recordsContent.classList.add("hidden");
  } else {
    elements.recordsToggle.setAttribute("aria-expanded", "true");
    elements.recordsContent.classList.remove("hidden");
  }
});

elements.ocsfRecordsToggle?.addEventListener("click", () => {
  const expanded = elements.ocsfRecordsToggle.getAttribute("aria-expanded") === "true";
  if (expanded) {
    elements.ocsfRecordsToggle.setAttribute("aria-expanded", "false");
    elements.ocsfRecordsContent.classList.add("hidden");
  } else {
    elements.ocsfRecordsToggle.setAttribute("aria-expanded", "true");
    elements.ocsfRecordsContent.classList.remove("hidden");
  }
});

window.addEventListener("load", () => {
loadDetectors();
loadFieldExtractors();
});

async function analyzeSnippet(payload) {
  const res = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ payload }),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `analyze failed (${res.status})`);
  }
  return res.json();
}

function applyOtelBody(analysis) {
  if (!analysis) {
    return;
  }
  if (!analysis.otelVersion) {
    analysis.otelVersion = defaultOtelVersion;
  }
  if (Array.isArray(analysis.records)) {
    analysis.records = analysis.records.map((record) => {
      if (record?.attributes?.body && record.body !== record.attributes.body) {
        return { ...record, body: record.attributes.body };
      }
      return record;
    });
  }
}

function applyOriginalRaw(analysis, originalLines, bodyTexts, severities = []) {
  if (!analysis || !Array.isArray(analysis.records)) {
    return;
  }
  analysis.records = analysis.records.map((record, index) => {
    const original = originalLines[index];
    const bodyText = bodyTexts[index];
    const severity = severities[index];
    const updated = original ? { ...record, raw: original } : { ...record };
    if (bodyText) {
      updated.body = bodyText;
    }
    if (severity && severity.trim() !== "") {
      const normalized = severity.toUpperCase();
      updated.severity = normalized;
      updated.attributes = {
        ...updated.attributes,
        severity: normalized,
      };
    }
    return updated;
  });
}

function extractBodyAndRaw(entries) {
  const bodyLines = [];
  const originalLines = [];
  const bodyTexts = [];
  const severities = [];
  entries.forEach((entry) => {
    const originalRaw =
      typeof entry === "string" ? entry : JSON.stringify(entry ?? {});
    const flattenedOriginal = flattenLogLine(originalRaw);
    originalLines.push(flattenedOriginal);

    if (!entry || typeof entry === "string") {
      if (typeof entry === "string") {
        const flattenedEntry = flattenLogLine(entry);
        if (flattenedEntry) {
          bodyLines.push(flattenedEntry);
        }
        bodyTexts.push(flattenedEntry);
        severities.push("");
      } else {
        bodyTexts.push("");
        severities.push("");
      }
      return;
    }

    const bodyValue =
      entry.body ??
      entry.log ??
      entry.message ??
      entry.payload ??
      (entry.attributes && entry.attributes.body);

    if (typeof bodyValue === "string" && bodyValue.trim() !== "") {
      const flattenedBody = flattenLogLine(bodyValue);
      if (flattenedBody) {
        bodyLines.push(flattenedBody);
      }
      bodyTexts.push(flattenedBody);
    } else {
      bodyTexts.push("");
    }

    const severityValue =
      entry.severity_text ??
      entry.severity ??
      entry.attributes?.event_type ??
      entry.attributes?.severity ??
      "";
    severities.push(severityValue);
  });

  return { bodyLines, originalLines, bodyTexts, severities };
}

function handleExportCsv() {
  const csv = buildCsvFromAnalysis();
  if (!csv) {
    alert("No data available to export.");
    return;
  }
  try {
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `parsed-records-${Date.now()}.csv`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  } catch (err) {
    console.error("export csv", err);
    alert("Unable to export CSV: " + err.message);
  }
}
