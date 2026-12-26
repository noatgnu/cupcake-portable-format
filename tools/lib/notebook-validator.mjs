import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { validateAgainstSchema } from "./schema-validator.mjs";

export const RECORD_TABLE_TO_SCHEMA_FILE = {
  notebook_provenance: "notebook-provenance-v1.schema.json",
  projects: "project-v1.schema.json",
  lab_groups: "lab-group-v1.schema.json",
  storage_objects: "storage-object-v1.schema.json",
  stored_reagents: "stored-reagent-v1.schema.json",
  reagent_actions: "reagent-action-v1.schema.json",
  stored_reagent_annotations: "stored-reagent-annotation-v1.schema.json",
  reagent_subscriptions: "reagent-subscription-v1.schema.json",
  instruments: "instrument-v1.schema.json",
  instrument_usages: "instrument-usage-v1.schema.json",
  maintenance_logs: "maintenance-log-v1.schema.json",
  instrument_jobs: "instrument-job-v1.schema.json",
  instrument_job_annotations: "instrument-job-annotation-v1.schema.json",
  metadata_tables: "metadata-table-v1.schema.json",
  metadata_table_templates: "metadata-table-template-v1.schema.json",
  favourite_metadata_options: "favourite-metadata-option-v1.schema.json",
  sample_pools: "sample-pool-v1.schema.json",
  sessions: "session-v1.schema.json",
  protocols: "protocol-v1.schema.json",
  protocol_ratings: "protocol-rating-v1.schema.json",
  step_variations: "step-variation-v1.schema.json",
  reagents: "reagent-v1.schema.json",
  step_reagents: "step-reagent-v1.schema.json",
  annotations: "annotation-v1.schema.json",
  annotation_folders: "annotation-folder-v1.schema.json",
  folder_annotations: "folder-annotation-v1.schema.json",
  time_keepers: "time-keeper-v1.schema.json",
  pending_operations: "pending-operation-v1.schema.json",
  transcription_terms: "transcription-term-v1.schema.json",
  instrument_job_notes: "instrument-job-note-v1.schema.json"
};

const UPLOAD_OPERATIONS = new Set([
  "createStepAudioAnnotation",
  "createSessionAudioAnnotation",
  "createStepImageAnnotation",
  "createSessionImageAnnotation",
  "createStepVideoAnnotation",
  "createSessionVideoAnnotation",
  "createStepSketchAnnotation",
  "createSessionSketchAnnotation",
  "UPLOAD_ANNOTATION_FILE",
  "CREATE_STEP_AUDIO_ANNOTATION",
  "CREATE_STEP_IMAGE_ANNOTATION",
  "CREATE_STEP_VIDEO_ANNOTATION",
  "createInstrumentJobFileNote"
]);

export class NotebookValidationError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = "NotebookValidationError";
    this.code = code;
  }
}

export function deterministicUuidV3(input) {
  const hash = crypto.createHash("md5").update(input, "utf8").digest();
  hash[6] = (hash[6] & 0x0f) | 0x30;
  hash[8] = (hash[8] & 0x3f) | 0x80;
  const hex = hash.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function loadV1Schemas(schemasDir) {
  const schemas = {
    manifest: JSON.parse(fs.readFileSync(path.join(schemasDir, "manifest-v1.schema.json"), "utf8")),
    records: {}
  };
  for (const [table, filename] of Object.entries(RECORD_TABLE_TO_SCHEMA_FILE)) {
    schemas.records[table] = JSON.parse(fs.readFileSync(path.join(schemasDir, filename), "utf8"));
  }
  return schemas;
}

export function validateNotebookV1(manifest, files, schemas) {
  const manifestErrors = validateAgainstSchema(manifest, schemas.manifest, "manifest");
  if (manifestErrors.length > 0) {
    throw new NotebookValidationError("malformedBackup", manifestErrors.join("; "));
  }

  const tables = {};
  const recordCounts = {};
  const attachmentEntries = new Set();
  const excludedAttachments = new Set(manifest.metadata.excludedAttachments);

  for (const entry of manifest.entries) {
    if (entry.kind === "attachment") {
      attachmentEntries.add(entry.identifier);
      continue;
    }
    if (!(entry.identifier in RECORD_TABLE_TO_SCHEMA_FILE)) {
      throw new NotebookValidationError(
        "unsupportedRecordType",
        `Unsupported record table: ${entry.identifier}`
      );
    }
    const raw = files.get(`records/${entry.identifier}.ndjson`).toString("utf8");
    const lines = raw.split("\n").filter((line) => line.length > 0);
    const parsed = [];
    const schema = schemas.records[entry.identifier];
    const seenIds = new Set();

    for (let i = 0; i < lines.length; i += 1) {
      let row;
      try {
        row = JSON.parse(lines[i]);
      } catch {
        throw new NotebookValidationError(
          "malformedBackup",
          `Invalid JSON in ${entry.identifier} line ${i + 1}`
        );
      }
      const errors = validateAgainstSchema(row, schema, `${entry.identifier}[${i}]`);
      if (errors.length > 0) {
        throw new NotebookValidationError("malformedBackup", errors.join("; "));
      }
      if (seenIds.has(row.id)) {
        throw new NotebookValidationError(
          "duplicateIdentifier",
          `Duplicate id ${row.id} in ${entry.identifier}`
        );
      }
      seenIds.add(row.id);
      parsed.push(row);
    }
    tables[entry.identifier] = parsed;
    recordCounts[entry.identifier] = parsed.length;
  }

  const getTable = (name) => tables[name] ?? [];
  const idSet = (name) => new Set(getTable(name).map((r) => r.id));

  if (getTable("notebook_provenance").length > 1) {
    throw new NotebookValidationError("malformedBackup", "At most one notebook_provenance record is allowed.");
  }

  const protocolIds = idSet("protocols");
  const sectionIds = new Set();
  const stepIds = new Set();
  for (const proto of getTable("protocols")) {
    for (const sec of proto.sections) {
      if (sectionIds.has(sec.id)) {
        throw new NotebookValidationError("duplicateIdentifier", `Duplicate section id ${sec.id}`);
      }
      sectionIds.add(sec.id);
      for (const step of sec.steps) {
        if (stepIds.has(step.id)) {
          throw new NotebookValidationError("duplicateIdentifier", `Duplicate step id ${step.id}`);
        }
        stepIds.add(step.id);
      }
    }
  }

  const sessionIds = idSet("sessions");
  const reagentIds = idSet("reagents");
  const projectIds = idSet("projects");
  const labGroupIds = idSet("lab_groups");
  const storageObjectIds = idSet("storage_objects");
  const storedReagentIds = idSet("stored_reagents");
  const instrumentIds = idSet("instruments");
  const instrumentJobIds = idSet("instrument_jobs");
  const metadataTableIds = idSet("metadata_tables");
  const folderIds = idSet("annotation_folders");

  const requireRef = (id, set, label) => {
    if (id != null && !set.has(id)) {
      throw new NotebookValidationError("danglingReference", `Dangling reference ${label}: ${id}`);
    }
  };

  for (const s of getTable("sessions")) {
    for (const pid of s.protocolIds) {
      requireRef(pid, protocolIds, "session.protocolIds");
    }
  }
  for (const sr of getTable("step_reagents")) {
    requireRef(sr.stepId, stepIds, "step_reagent.stepId");
    requireRef(sr.reagentId, reagentIds, "step_reagent.reagentId");
  }
  for (const sv of getTable("step_variations")) {
    requireRef(sv.stepId, stepIds, "step_variation.stepId");
    requireRef(sv.sessionId, sessionIds, "step_variation.sessionId");
  }
  for (const pr of getTable("protocol_ratings")) {
    requireRef(pr.protocolId, protocolIds, "protocol_rating.protocolId");
  }
  const checkAttachment = (record, label) => {
    if (!record.attachment) return;
    if (record.attachment.id !== record.id) {
      throw new NotebookValidationError("malformedBackup", `Attachment id ${record.attachment.id} must match ${label} id ${record.id}`);
    }
    if (record.attachment.origin === "pendingLocal") {
      if (!attachmentEntries.has(record.id)) {
        throw new NotebookValidationError("missingAttachment", `Missing pendingLocal attachment ${record.id}`);
      }
    } else if (record.attachment.origin === "server") {
      if (!attachmentEntries.has(record.id) && !excludedAttachments.has(record.id)) {
        throw new NotebookValidationError("missingAttachment", `Server attachment ${record.id} neither bundled nor excluded`);
      }
    }
  };
  for (const ann of getTable("annotations")) {
    requireRef(ann.sessionId, sessionIds, "annotation.sessionId");
    requireRef(ann.stepId, stepIds, "annotation.stepId");
    checkAttachment(ann, "annotation");
  }
  for (const folder of getTable("annotation_folders")) {
    requireRef(folder.sessionId, sessionIds, "annotation_folder.sessionId");
    requireRef(folder.parentFolderId, folderIds, "annotation_folder.parentFolderId");
  }
  for (const fa of getTable("folder_annotations")) {
    requireRef(fa.folderId, folderIds, "folder_annotation.folderId");
  }
  for (const tk of getTable("time_keepers")) {
    requireRef(tk.sessionId, sessionIds, "time_keeper.sessionId");
    requireRef(tk.stepId, stepIds, "time_keeper.stepId");
  }
  for (const so of getTable("storage_objects")) {
    requireRef(so.parentStorageObjectId, storageObjectIds, "storage_object.parentStorageObjectId");
  }
  for (const lg of getTable("lab_groups")) {
    requireRef(lg.parentGroupId, labGroupIds, "lab_group.parentGroupId");
  }
  for (const sr of getTable("stored_reagents")) {
    requireRef(sr.storageObjectId, storageObjectIds, "stored_reagent.storageObjectId");
    requireRef(sr.reagentId, reagentIds, "stored_reagent.reagentId");
  }
  for (const ra of getTable("reagent_actions")) {
    requireRef(ra.storedReagentId, storedReagentIds, "reagent_action.storedReagentId");
  }
  for (const sra of getTable("stored_reagent_annotations")) {
    requireRef(sra.storedReagentId, storedReagentIds, "stored_reagent_annotation.storedReagentId");
  }
  for (const rs of getTable("reagent_subscriptions")) {
    requireRef(rs.storedReagentId, storedReagentIds, "reagent_subscription.storedReagentId");
  }
  for (const iu of getTable("instrument_usages")) {
    requireRef(iu.instrumentId, instrumentIds, "instrument_usage.instrumentId");
  }
  for (const ml of getTable("maintenance_logs")) {
    requireRef(ml.instrumentId, instrumentIds, "maintenance_log.instrumentId");
  }
  for (const job of getTable("instrument_jobs")) {
    requireRef(job.projectId, projectIds, "instrument_job.projectId");
    requireRef(job.instrumentId, instrumentIds, "instrument_job.instrumentId");
    requireRef(job.labGroupId, labGroupIds, "instrument_job.labGroupId");
  }
  const sessionAnnotationIds = new Set(getTable("annotations").filter((ann) => ann.stepId == null).map((ann) => ann.id));
  for (const mt of getTable("metadata_tables")) {
    requireRef(mt.instrumentJobId, instrumentJobIds, "metadata_table.instrumentJobId");
    requireRef(mt.sessionAnnotationId, sessionAnnotationIds, "metadata_table.sessionAnnotationId");
  }
  for (const mtt of getTable("metadata_table_templates")) {
    requireRef(mtt.labGroupId, labGroupIds, "metadata_table_template.labGroupId");
  }
  for (const fmo of getTable("favourite_metadata_options")) {
    requireRef(fmo.labGroupId, labGroupIds, "favourite_metadata_option.labGroupId");
  }
  for (const ija of getTable("instrument_job_annotations")) {
    requireRef(ija.instrumentJobId, instrumentJobIds, "instrument_job_annotation.instrumentJobId");
  }
  const annotationIds = idSet("annotations");
  for (const note of getTable("instrument_job_notes")) {
    requireRef(note.instrumentJobId, instrumentJobIds, "instrument_job_note.instrumentJobId");
    if (annotationIds.has(note.id)) {
      throw new NotebookValidationError("malformedBackup", `Instrument job note ${note.id} reuses an annotation id`);
    }
    checkAttachment(note, "instrument job note");
  }
  for (const sp of getTable("sample_pools")) {
    requireRef(sp.metadataTableId, metadataTableIds, "sample_pool.metadataTableId");
  }
  for (const term of getTable("transcription_terms")) {
    requireRef(term.projectId, projectIds, "transcription_term.projectId");
    requireRef(term.protocolId, protocolIds, "transcription_term.protocolId");
    const hasProject = term.projectId != null || term.projectServerId != null;
    const hasProtocol = term.protocolId != null || term.protocolServerId != null;
    const consistent =
      (term.scope === "global" && !hasProject && !hasProtocol) ||
      (term.scope === "project" && hasProject && !hasProtocol) ||
      (term.scope === "protocol" && hasProtocol && !hasProject);
    if (!consistent) {
      throw new NotebookValidationError(
        "malformedBackup",
        `Transcription term ${term.id} has scope ${term.scope} but does not name exactly that parent`
      );
    }
  }
  for (const op of getTable("pending_operations")) {
    if (UPLOAD_OPERATIONS.has(op.operation) && op.targetKind === "local") {
      if (!attachmentEntries.has(op.relatedId)) {
        throw new NotebookValidationError(
          "missingAttachment",
          `Pending upload operation ${op.id} missing attachment ${op.relatedId}`
        );
      }
    }
  }

  return {
    recordCounts,
    attachmentIds: [...attachmentEntries].sort(),
    excludedAttachments: [...excludedAttachments].sort()
  };
}
