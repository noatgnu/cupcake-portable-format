import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { encryptEnvelope } from "./lib/envelope.mjs";
import { packPayload, sha256Hex } from "./lib/payload.mjs";
import { deterministicUuidV3 } from "./lib/notebook-validator.mjs";
import { frozenHashFor, loadFrozen } from "./lib/frozen.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const POS_DIR = path.join(ROOT, "fixtures", "v1", "positive");
const NEG_DIR = path.join(ROOT, "fixtures", "v1", "negative");

fs.mkdirSync(POS_DIR, { recursive: true });
fs.mkdirSync(NEG_DIR, { recursive: true });

const FIXED_SALT = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
const FIXED_NONCE = Buffer.from("a0a1a2a3a4a5a6a7", "hex");
const TEST_PASSPHRASE = "cupcake-v1-conformance";

const NODE_VECTOR_B64 =
  "Q1VQQ0FLRUIBAAknwAABAgMEBQYHCAkKCwwNDg+goaKjpKWmpwAAABHwPCTZ4LCesmdQB9sxDEqL6QQlaf1XpF+xatTVoYw78aMAAAAA+MOw8gvDVA2clGbUX/1nHg==";
const ANDROID_ENVELOPE_B64 =
  "Q1VQQ0FLRUIBAAknwBacZ0qlbrZTBv0E3Jvk6UsPOzlM4tRPegAAAB6YXfVxmsx0d/zvPJM78jQ8crxd6Jo9JvpbcQwCQTodsS0cXJf1WVmfcJltugJZAAAAADPzUYVsJI4yCwmJeo/bkgc=";
const ANDROID_PAYLOAD_B64 =
  "Q1VQUEFZMDEAAAHCeyJ2ZXJzaW9uIjoxLCJtZXRhZGF0YSI6eyJwbGF0Zm9ybSI6ImFuZHJvaWQiLCJhcHBWZXJzaW9uIjoiZml4dHVyZSIsInNjaGVtYVZlcnNpb24iOiIyNSIsImV4Y2x1ZGVkQXR0YWNobWVudHMiOltdfSwiZW50cmllcyI6W3sia2luZCI6InJlY29yZHMiLCJpZGVudGlmaWVyIjoic2Vzc2lvbnMiLCJieXRlQ291bnQiOjcxLCJzaGEyNTYiOiIwYWVlNDMxNDliZDYzYzAxNjMzMDQ2YjA1MDAzYWQ1NGIzOWFhM2Y5NTRhYzVlNzM5ZWVkZWYxY2U1ZGFlN2JiIn0seyJraW5kIjoiYXR0YWNobWVudCIsImlkZW50aWZpZXIiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDIiLCJieXRlQ291bnQiOjQsInNoYTI1NiI6ImU2ZThjYjQyOTg2NGI4ZThkN2ZlOTVlNTMzNjBkYmQwMDc1NjMxNjgxM2ZiMWU0YTAzYTc3OGQ0NjMyZGJkZTYifV0sInJlY29yZFNjaGVtYVZlcnNpb24iOjF9eyJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsIm5hbWUiOiJPZmZsaW5lIHNlc3Npb24ifQoBAwUH";
const ANDROID_BACKUP_B64 =
  "Q1VQQ0FLRUIBAAknwEHpUPxYjixAbYy2vcrBEaCh8ZZfglGBtAAAAhmJ06ekW2Nci3Xk5AMq91kvscGaVkBLYLK3Sd9+9u1KUc/652DsrBzlivIAlnzqv80hGI72lIt876FFZVif7tAED9tThUiMvRqucZnd0hwRS+J5veCWBRQTimUyrQfC4UErpHKHMaTMFA2u754nQApMOpSEaRaE5qu/mYMRHjE0jbIFFHoXX0QINZNcE1gjUqflNrDtoR5/Z+kyQVvEMbfSlH95nzD/TLkgrbHmV/5McP5lHiXpW1exh13zIzVpSH+mJrWOkckbN7K/aUsuCc+3/0de5wWvkYrPztaIXFRPt2ORfK1z8LejOq3GzL2X+FR0TFbGYEjKA1rNxuO9yGe4szwAlUmQZY4utD47AXOhjqboros8hvWlCSk29DrUASSzG0ZaCXprj8PO/SvlUEnmd8jfwnVl64O+e7N7gZjaNPunapUR+UFqR6FGlAiHPFicB2vlFJhsKe4UNgclnfMqT2CVZkq3cLB6PC7q7pniRPSODfEiB+VS6QTHSL9b2/3KHLhv0RXnDPYIkGh89kePy1wrXWJH+FVQvM7WgAFtPNMURA9UkWIg/1FIBcFsoUG/fMS7Dl7+UOWTLxAEcDLXU8tj3mzVD5h9PehoAkiCNU9YXwCVU2Sp9adY0+LLG7QReZwFuqYrxJ1I5P5LSVSRIdrM1yymat1PqVEwC/DvGqtMPRkCWqu9VJckIQq4VPLSlaw2hzt5sRlxQ/Ti7pHPRNBBTNh7wbVEAAAAADH/ddWsweXjFggtA7FZt+4=";

function ndjson(rows) {
  return Buffer.from(rows.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
}

const FROZEN = loadFrozen();

const INTRODUCED_IN = {
  "notebook-authorship-v1-1": "1.1.0",
  "notebook-bench-values-v1-2": "1.2.0",
  "notebook-dangling-session-annotation-table": "1.2.0",
  "notebook-checklist-progress-v1-3": "1.3.0",
  "notebook-dictation-terms-v1-4": "1.4.0",
  "notebook-dangling-transcription-term": "1.4.0",
  "notebook-transcription-term-scope-mismatch": "1.4.0",
  "notebook-job-notes-v1-5": "1.5.0",
  "notebook-dangling-job-note": "1.5.0",
  "notebook-job-note-missing-attachment": "1.5.0"
};

function writeFixture(filePath, contents) {
  const buf = Buffer.isBuffer(contents) ? contents : Buffer.from(contents, "utf8");
  const relativePath = path.relative(path.join(ROOT, "fixtures"), filePath).split(path.sep).join("/");
  const frozen = frozenHashFor(FROZEN, relativePath);
  if (frozen) {
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    if (sha256 !== frozen.sha256) {
      throw new Error(
        `${relativePath} is frozen in contract ${frozen.version} and must not change. Add a new fixture file instead.`
      );
    }
  }
  fs.writeFileSync(filePath, buf);
}

function writeBin(dir, name, buf) {
  writeFixture(path.join(dir, name), buf);
}

function buildFullNotebookSources(transformTables = (tables) => tables, extraAttachments = []) {
  const ts = 1765632000000;
  const ids = {
    provenance: "10000000-0000-4000-8000-000000000001",
    project: "10000000-0000-4000-8000-000000000002",
    labGroup: deterministicUuidV3("cupcake:portable:v1:lab-group:10"),
    storageParent: deterministicUuidV3("cupcake:portable:v1:storage-object:20"),
    storageChild: deterministicUuidV3("cupcake:portable:v1:storage-object:21"),
    reagent: "10000000-0000-4000-8000-000000000003",
    storedReagent: "10000000-0000-4000-8000-000000000004",
    reagentAction: "10000000-0000-4000-8000-000000000005",
    storedReagentAnn: deterministicUuidV3("cupcake:portable:v1:stored-reagent-annotation:30"),
    reagentSub: deterministicUuidV3("cupcake:portable:v1:reagent-subscription:31"),
    instrument: deterministicUuidV3("cupcake:portable:v1:instrument:40"),
    instrumentUsage: "10000000-0000-4000-8000-000000000006",
    maintenanceLog: deterministicUuidV3("cupcake:portable:v1:maintenance-log:41"),
    instrumentJob: "10000000-0000-4000-8000-000000000007",
    instrumentJobAnn: deterministicUuidV3("cupcake:portable:v1:instrument-job-annotation:42"),
    metadataTable: "10000000-0000-4000-8000-000000000008",
    metadataCol: "10000000-0000-4000-8000-000000000009",
    metadataTemplate: "10000000-0000-4000-8000-000000000010",
    favouriteOption: "10000000-0000-4000-8000-000000000011",
    samplePool: "10000000-0000-4000-8000-000000000012",
    protocol: "10000000-0000-4000-8000-000000000013",
    section: "10000000-0000-4000-8000-000000000014",
    step: "10000000-0000-4000-8000-000000000015",
    session: "10000000-0000-4000-8000-000000000016",
    protocolRating: "10000000-0000-4000-8000-000000000017",
    stepVariation: "10000000-0000-4000-8000-000000000018",
    stepReagent: "10000000-0000-4000-8000-000000000019",
    annLocalPhoto: "10000000-0000-4000-8000-000000000020",
    annServerBundled: "10000000-0000-4000-8000-000000000021",
    annServerExcluded: "10000000-0000-4000-8000-000000000022",
    folder: "10000000-0000-4000-8000-000000000023",
    folderAnn: "10000000-0000-4000-8000-000000000024",
    timeKeeper: "10000000-0000-4000-8000-000000000025",
    pendingUploadOp: "10000000-0000-4000-8000-000000000026",
    pendingDeleteOp: "10000000-0000-4000-8000-000000000027"
  };

  const localPhotoBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02, 0x03, 0x04]);
  const serverAudioBytes = Buffer.from("CUPCAKE_TEST_AUDIO_PAYLOAD_V1", "utf8");

  const tables = {
    notebook_provenance: [
      {
        id: ids.provenance,
        baseUrl: "https://lab.example.org/api/v1/",
        currentUserServerId: "7",
        username: "researcher",
        email: "researcher@example.org",
        firstName: "Lab",
        lastName: "Researcher",
        isStaff: false,
        defaultSdrfSchema: "default"
      }
    ],
    projects: [
      {
        id: ids.project,
        sourceServerId: "101",
        name: "Sample Preparation Study",
        description: "Synthetic portable v1 conformance project",
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    lab_groups: [
      {
        id: ids.labGroup,
        sourceServerId: "10",
        name: "Core Lab Group",
        description: "Shared laboratory group",
        parentGroupId: null,
        parentGroupServerId: null,
        parentGroupName: null,
        fullPathNames: ["Core Lab Group"],
        creatorServerId: "7",
        creatorName: "Lab Researcher",
        isActive: true,
        allowMemberInvites: true,
        allowProcessJobs: true,
        memberCount: 5,
        subGroupsCount: 0,
        isCreator: true,
        isMember: true,
        canInvite: true,
        canManage: true,
        canProcessJobs: true,
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    storage_objects: [
      {
        id: ids.storageParent,
        sourceServerId: "20",
        objectType: "freezer",
        name: "Cold Room Freezer A",
        description: "-20C storage",
        parentStorageObjectId: null,
        parentStorageObjectServerId: null,
        parentStorageObjectName: null,
        accessLabGroupServerIds: ["10"],
        canDelete: true,
        ownerUsername: "researcher",
        pngBase64: null,
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      },
      {
        id: ids.storageChild,
        sourceServerId: "21",
        objectType: "shelf",
        name: "Shelf 1",
        description: "Top shelf",
        parentStorageObjectId: ids.storageParent,
        parentStorageObjectServerId: "20",
        parentStorageObjectName: "Cold Room Freezer A",
        accessLabGroupServerIds: ["10"],
        canDelete: true,
        ownerUsername: "researcher",
        pngBase64: null,
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    reagents: [
      {
        id: ids.reagent,
        sourceServerId: "201",
        name: "Buffer Solution A",
        unit: "mL",
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    stored_reagents: [
      {
        id: ids.storedReagent,
        sourceServerId: "202",
        reagentId: ids.reagent,
        reagentServerId: "201",
        reagentName: "Buffer Solution A",
        reagentUnit: "mL",
        storageObjectId: ids.storageChild,
        storageObjectServerId: "21",
        storageObjectName: "Shelf 1",
        quantity: 500,
        currentQuantity: 450,
        barcode: "BUF-A-001",
        expirationDate: "2027-06-30",
        lowStockThreshold: 50,
        molecularWeight: null,
        notes: "Store chilled",
        shareable: true,
        accessAll: false,
        accessUserServerIds: ["7"],
        accessLabGroupServerIds: ["10"],
        notifyOnLowStock: true,
        pngBase64: null,
        metadataTableServerId: "301",
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    reagent_actions: [
      {
        id: ids.reagentAction,
        sourceServerId: "203",
        storedReagentId: ids.storedReagent,
        actionType: "reserve",
        quantity: 50,
        notes: "Reserved for run 1",
        sessionServerId: "401",
        stepServerId: "502",
        stepReagentServerId: "601",
        createdAtUnixMs: ts
      }
    ],
    stored_reagent_annotations: [
      {
        id: ids.storedReagentAnn,
        sourceServerId: "30",
        storedReagentId: ids.storedReagent,
        storedReagentServerId: "202",
        folderServerId: "701",
        folderName: "Certificates",
        text: "Lot verified",
        type: "text",
        scratched: false
      }
    ],
    reagent_subscriptions: [
      {
        id: ids.reagentSub,
        sourceServerId: "31",
        storedReagentId: ids.storedReagent,
        storedReagentServerId: "202",
        notifyOnLowStock: true,
        notifyOnExpiry: true
      }
    ],
    instruments: [
      {
        id: ids.instrument,
        sourceServerId: "40",
        name: "Analytical Balance 1",
        description: "Benchtop precision balance",
        enabled: true,
        acceptsBookings: true,
        allowOverlappingBookings: false,
        maintenanceOverdue: false,
        metadataTableServerId: null,
        ownerServerId: "7",
        ownerUsername: "researcher",
        isVaulted: false,
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    instrument_usages: [
      {
        id: ids.instrumentUsage,
        sourceServerId: "405",
        instrumentId: ids.instrument,
        instrumentServerId: "40",
        instrumentName: "Analytical Balance 1",
        timeStartedIso: "2026-12-13T10:00:00Z",
        timeEndedIso: "2026-12-13T11:00:00Z",
        timeStartedUnixMs: ts,
        timeEndedUnixMs: ts + 3600000,
        description: "Sample weighing",
        approved: true,
        maintenance: false,
        createdAtUnixMs: ts
      }
    ],
    maintenance_logs: [
      {
        id: ids.maintenanceLog,
        sourceServerId: "41",
        instrumentId: ids.instrument,
        instrumentServerId: "40",
        instrumentName: "Analytical Balance 1",
        maintenanceDate: "2026-12-01",
        maintenanceType: "calibration",
        status: "completed",
        description: "Annual calibration",
        notes: "Passed tolerance check",
        isTemplate: false
      }
    ],
    instrument_jobs: [
      {
        id: ids.instrumentJob,
        sourceServerId: "406",
        jobName: "Run 001",
        jobType: "analysis",
        status: "submitted",
        projectId: ids.project,
        projectServerId: "101",
        instrumentId: ids.instrument,
        instrumentServerId: "40",
        labGroupId: ids.labGroup,
        labGroupServerId: "10",
        labGroupName: "Core Lab Group",
        submittedAt: "2026-12-13T12:00:00Z",
        completedAt: null,
        metadataTableServerId: "301",
        metadataTableName: "Run 001 SDRF",
        staffServerIds: ["7"],
        staffUsernames: ["researcher"],
        canEditStaffOnlyColumns: false,
        funder: "Grant A",
        costCenter: "CC-100",
        ownerServerId: "7",
        ownerUsername: "researcher",
        isLocallyAuthored: false,
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    instrument_job_annotations: [
      {
        id: ids.instrumentJobAnn,
        sourceServerId: "42",
        instrumentJobId: ids.instrumentJob,
        text: "Standard QC passed",
        type: "text",
        role: "user",
        order: 0,
        instrumentUsageId: ids.instrumentUsage,
        instrumentUsageServerId: "405"
      }
    ],
    metadata_tables: [
      {
        id: ids.metadataTable,
        sourceServerId: "301",
        cacheKey: "server:301",
        name: "Run 001 SDRF",
        description: "Sample metadata",
        sampleCount: 2,
        version: "1.0",
        ownerUsername: "researcher",
        labGroupName: "Core Lab Group",
        isPublished: false,
        canEdit: true,
        instrumentJobId: ids.instrumentJob,
        columns: [
          {
            id: ids.metadataCol,
            sourceServerId: "302",
            localTempColumnId: null,
            name: "characteristics[organism]",
            displayName: "Organism",
            type: "characteristics",
            columnPosition: 0,
            value: "Homo sapiens",
            notApplicable: false,
            notAvailable: false,
            mandatory: true,
            hidden: false,
            readonly: false,
            staffOnly: false,
            ontologyType: "species",
            modifiers: []
          }
        ]
      }
    ],
    metadata_table_templates: [
      {
        id: ids.metadataTemplate,
        sourceServerId: "305",
        name: "Default Proteomics Template",
        description: "Baseline columns",
        ownerUsername: "researcher",
        visibility: "group",
        isDefault: true,
        columnCount: 1,
        labGroupId: ids.labGroup,
        labGroupServerId: "10",
        canEdit: true,
        canDelete: false,
        schemaNames: ["default"],
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts
      }
    ],
    favourite_metadata_options: [
      {
        id: ids.favouriteOption,
        sourceServerId: "306",
        name: "characteristics[organism]",
        type: "characteristics",
        value: "Homo sapiens",
        displayValue: "Homo sapiens",
        userServerId: "7",
        userUsername: "researcher",
        labGroupId: ids.labGroup,
        labGroupServerId: "10",
        labGroupName: "Core Lab Group",
        isGlobal: false,
        pendingDeletion: false
      }
    ],
    sample_pools: [
      {
        id: ids.samplePool,
        sourceServerId: "307",
        metadataTableId: ids.metadataTable,
        metadataTableServerId: "301",
        poolName: "Pool 1",
        poolDescription: "Reference pool",
        pooledOnlySamples: [1],
        pooledAndIndependentSamples: [2],
        isReference: true,
        sdrfValue: "SN=Pool 1",
        totalSamples: 2
      }
    ],
    protocols: [
      {
        id: ids.protocol,
        title: "Buffer Preparation Protocol",
        description: "<p>Prepare buffer and incubate.</p>",
        enabled: true,
        isLocallyAuthored: false,
        createdAtUnixMs: ts,
        updatedAtUnixMs: ts,
        source: {
          serverId: "500",
          ownerServerId: "7",
          editorServerIds: ["7"],
          viewerServerIds: []
        },
        sections: [
          {
            id: ids.section,
            sourceServerId: "501",
            description: "Preparation",
            order: 0,
            durationSeconds: 300,
            steps: [
              {
                id: ids.step,
                sourceServerId: "502",
                description: "<p>Add %601.quantity% %601.unit% of %601.name%.</p>",
                order: 0,
                durationSeconds: 300
              }
            ]
          }
        ]
      }
    ],
    sessions: [
      {
        id: ids.session,
        name: "Bench Run 1",
        enabled: true,
        isRunning: false,
        isLocallyAuthored: false,
        status: "active",
        createdAtUnixMs: ts,
        protocolIds: [ids.protocol],
        source: {
          serverId: "401",
          uniqueId: "bench-run-1",
          protocolServerIds: ["500"],
          projectServerIds: ["101"],
          ownerServerId: "7",
          editorServerIds: ["7"],
          viewerServerIds: []
        }
      }
    ],
    protocol_ratings: [
      {
        id: ids.protocolRating,
        sourceServerId: "510",
        protocolId: ids.protocol,
        protocolServerId: "500",
        complexityRating: 3,
        durationRating: 2
      }
    ],
    step_variations: [
      {
        id: ids.stepVariation,
        sourceServerId: "511",
        stepId: ids.step,
        stepServerId: "502",
        sessionId: ids.session,
        sessionServerId: "401",
        description: "Extended mix for viscous sample",
        durationSeconds: 420
      }
    ],
    step_reagents: [
      {
        id: ids.stepReagent,
        sourceServerId: "601",
        stepId: ids.step,
        reagentId: ids.reagent,
        quantity: 50,
        scalable: true,
        scalableFactor: 1.0
      }
    ],
    annotations: [
      {
        id: ids.annLocalPhoto,
        sourceServerId: null,
        sessionId: ids.session,
        stepId: ids.step,
        annotationType: "image",
        text: "Offline bench photo",
        order: 0,
        scratched: false,
        createdAtUnixMs: ts,
        transcription: null,
        language: null,
        translation: null,
        sourceInstrumentUsageId: null,
        attachment: {
          id: ids.annLocalPhoto,
          origin: "pendingLocal",
          fileExtension: "png"
        }
      },
      {
        id: ids.annServerBundled,
        sourceServerId: "801",
        sessionId: ids.session,
        stepId: ids.step,
        annotationType: "audio",
        text: "Voice note downloaded before export",
        order: 1,
        scratched: false,
        createdAtUnixMs: ts + 1000,
        transcription: "Buffer mixed cleanly.",
        language: "en",
        translation: null,
        sourceInstrumentUsageId: "405",
        attachment: {
          id: ids.annServerBundled,
          origin: "server",
          fileExtension: "m4a"
        }
      },
      {
        id: ids.annServerExcluded,
        sourceServerId: "802",
        sessionId: ids.session,
        stepId: null,
        annotationType: "video",
        text: "Large server-only video excluded from offline export",
        order: 2,
        scratched: false,
        createdAtUnixMs: ts + 2000,
        transcription: null,
        language: null,
        translation: null,
        sourceInstrumentUsageId: null,
        attachment: {
          id: ids.annServerExcluded,
          origin: "server",
          fileExtension: "mp4"
        }
      }
    ],
    annotation_folders: [
      {
        id: ids.folder,
        sourceServerId: "701",
        folderName: "Run 1 Attachments",
        parentFolderId: null,
        parentFolderServerId: null,
        sessionId: ids.session,
        sessionServerId: "401",
        childFoldersCount: 0,
        annotationsCount: 1,
        canEdit: true,
        canDelete: true
      }
    ],
    folder_annotations: [
      {
        id: ids.folderAnn,
        sourceServerId: "702",
        folderId: ids.folder,
        folderServerId: "701",
        text: "Folder summary note",
        type: "text",
        transcribed: false,
        transcription: null,
        language: null,
        translation: null
      }
    ],
    time_keepers: [
      {
        id: ids.timeKeeper,
        sourceServerId: "901",
        sessionId: ids.session,
        stepId: ids.step,
        started: false,
        startTimeIso: "2026-12-13T12:05:00Z",
        currentDurationSeconds: 180,
        originalDurationSeconds: 300
      }
    ],
    pending_operations: [
      {
        id: ids.pendingUploadOp,
        sourcePlatform: "apple",
        operation: "createStepImageAnnotation",
        targetKind: "local",
        relatedId: ids.annLocalPhoto,
        payloadBase64: Buffer.from(JSON.stringify({ stepId: ids.step }), "utf8").toString("base64"),
        sourceState: "pending",
        dispatch: "paused",
        retryCount: 0,
        createdAtUnixMs: ts,
        sequence: "1"
      },
      {
        id: ids.pendingDeleteOp,
        sourcePlatform: "android",
        operation: "DELETE_ANNOTATION",
        targetKind: "server",
        relatedId: "999",
        payloadBase64: null,
        sourceState: "failed",
        dispatch: "paused",
        retryCount: 2,
        createdAtUnixMs: ts + 500,
        sequence: "2"
      }
    ]
  };

  const finalTables = transformTables(tables);
  const sources = Object.entries(finalTables).map(([identifier, rows]) => ({
    kind: "records",
    identifier,
    data: ndjson(rows)
  }));
  sources.push({ kind: "attachment", identifier: ids.annLocalPhoto, data: localPhotoBytes });
  sources.push({ kind: "attachment", identifier: ids.annServerBundled, data: serverAudioBytes });
  for (const extra of extraAttachments) {
    sources.push({ kind: "attachment", identifier: extra.id, data: extra.data });
  }

  const metadata = {
    platform: "apple",
    appVersion: "1.0.0",
    schemaVersion: "1.0.0",
    excludedAttachments: [ids.annServerExcluded]
  };

  const expectedCounts = Object.fromEntries(Object.entries(finalTables).map(([k, v]) => [k, v.length]));
  const expectedAttachments = {
    [ids.annLocalPhoto]: sha256Hex(localPhotoBytes),
    [ids.annServerBundled]: sha256Hex(serverAudioBytes),
    ...Object.fromEntries(extraAttachments.map((extra) => [extra.id, sha256Hex(extra.data)]))
  };

  return { metadata, sources, ids, expectedCounts, expectedAttachments };
}

function withAuthorship(tables) {
  const jane = { serverId: "3", username: "jane.doe" };
  const john = { serverId: "4", username: "john.doe" };
  const created = (row, author) =>
    row.sourceServerId ? { ...row, createdByServerId: author.serverId, createdByUsername: author.username } : row;
  const owned = (row, author) =>
    row.source?.serverId
      ? { ...row, source: { ...row.source, ownerServerId: author.serverId, ownerUsername: author.username } }
      : row;
  return {
    ...tables,
    annotations: tables.annotations.map((row, index) => created(row, index % 2 === 0 ? jane : john)),
    stored_reagent_annotations: tables.stored_reagent_annotations.map((row) => created(row, john)),
    reagent_actions: tables.reagent_actions.map((row) => created(row, jane)),
    time_keepers: tables.time_keepers.map((row) => created(row, jane)),
    instrument_usages: tables.instrument_usages.map((row) => created(row, john)),
    annotation_folders: tables.annotation_folders.map((row) => created(row, jane)),
    folder_annotations: tables.folder_annotations.map((row) => created(row, john)),
    sessions: tables.sessions.map((row) => owned(row, jane)),
    protocols: tables.protocols.map((row) => owned(row, jane))
  };
}

function withBenchValues(tables, annotationRef) {
  const ts = 1765632000000;
  const session = tables.sessions[0];
  const noteId = "10000000-0000-4000-8000-000000000030";
  return {
    ...tables,
    annotations: [
      ...tables.annotations,
      {
        id: noteId,
        sourceServerId: null,
        sessionId: session.id,
        stepId: null,
        annotationType: "text",
        text: "Bench values",
        order: 9,
        scratched: false,
        createdAtUnixMs: ts + 900,
        transcription: null,
        language: null,
        translation: null,
        sourceInstrumentUsageId: null,
        attachment: null
      }
    ],
    metadata_tables: [
      ...tables.metadata_tables,
      {
        id: "10000000-0000-4000-8000-000000000031",
        sourceServerId: null,
        cacheKey: "table:-1",
        name: "Bench values",
        description: null,
        sampleCount: 0,
        version: "1.0",
        ownerUsername: null,
        labGroupName: null,
        isPublished: false,
        canEdit: true,
        instrumentJobId: null,
        sessionAnnotationId: annotationRef ?? noteId,
        columns: [
          {
            id: "10000000-0000-4000-8000-000000000032",
            sourceServerId: null,
            localTempColumnId: "-1",
            name: "pH",
            displayName: "pH",
            type: "characteristics",
            columnPosition: 0,
            value: "7.4",
            notApplicable: false,
            notAvailable: false,
            mandatory: false,
            hidden: false,
            readonly: false,
            staffOnly: false,
            ontologyType: null,
            modifiers: []
          }
        ]
      }
    ],
    pending_operations: [
      ...tables.pending_operations,
      {
        id: "10000000-0000-4000-8000-000000000033",
        sourcePlatform: "apple",
        operation: "setSessionAnnotationMetadataValue",
        targetKind: "local",
        relatedId: noteId,
        payloadBase64: Buffer.from(JSON.stringify({ columnName: "pH", value: "7.4" }), "utf8").toString("base64"),
        sourceState: "pending",
        dispatch: "paused",
        retryCount: 0,
        createdAtUnixMs: ts + 950,
        sequence: "3"
      }
    ]
  };
}

function withChecklistProgress(tables) {
  return {
    ...tables,
    sessions: tables.sessions.map((session) => ({
      ...session,
      completedStepIds: ["10000000-0000-4000-8000-000000000015"],
      completedStepReagentIds: ["10000000-0000-4000-8000-000000000019"]
    }))
  };
}

function withTranscriptionTerms(tables, overrides = {}) {
  const projectId = tables.projects[0].id;
  const protocolId = tables.protocols[0].id;
  const ts = 1765632000000;
  return {
    ...tables,
    transcription_terms: [
      {
        id: "10000000-0000-4000-8000-000000000040",
        sourceServerId: "701",
        text: "RAB8A",
        spokenForm: "rab eight a",
        scope: "global",
        projectId: null,
        projectServerId: null,
        protocolId: null,
        protocolServerId: null,
        canEdit: true,
        pendingDeletion: false,
        pendingUpdate: false,
        createdAtUnixMs: ts
      },
      {
        id: "10000000-0000-4000-8000-000000000041",
        sourceServerId: "702",
        text: "LRRK2",
        spokenForm: "lark two",
        scope: "project",
        projectId: overrides.projectId ?? projectId,
        projectServerId: "101",
        protocolId: null,
        protocolServerId: null,
        canEdit: false,
        pendingDeletion: false,
        pendingUpdate: true,
        createdAtUnixMs: ts + 1
      },
      {
        id: "10000000-0000-4000-8000-000000000042",
        sourceServerId: null,
        text: "Superdex 75",
        spokenForm: "",
        scope: overrides.protocolScope ?? "protocol",
        projectId: null,
        projectServerId: null,
        protocolId,
        protocolServerId: null,
        canEdit: true,
        pendingDeletion: false,
        pendingUpdate: false,
        createdAtUnixMs: ts + 2
      }
    ],
    pending_operations: [
      ...tables.pending_operations,
      {
        id: "10000000-0000-4000-8000-000000000043",
        sourcePlatform: "apple",
        operation: "createTranscriptionTerm",
        targetKind: "local",
        relatedId: "10000000-0000-4000-8000-000000000042",
        payloadBase64: null,
        sourceState: "pending",
        dispatch: "paused",
        retryCount: 0,
        createdAtUnixMs: ts + 3,
        sequence: "3"
      }
    ]
  };
}

const JOB_NOTE_RECORDING_ID = "10000000-0000-4000-8000-000000000051";
const JOB_NOTE_RECORDING_BYTES = Buffer.from("CUPCAKE_TEST_JOB_NOTE_AUDIO_V1", "utf8");

function withJobNotes(tables, overrides = {}) {
  const jobId = overrides.instrumentJobId ?? tables.instrument_jobs[0].id;
  const ts = 1765632000000;
  return {
    ...tables,
    instrument_job_notes: [
      {
        id: "10000000-0000-4000-8000-000000000050",
        sourceServerId: "421",
        sourceAnnotationServerId: "821",
        instrumentJobId: jobId,
        annotationType: "text",
        text: "Samples are in the -80 freezer, rack B.",
        role: "user",
        order: 0,
        scratched: false,
        transcribed: false,
        transcription: null,
        language: null,
        translation: null,
        canEdit: true,
        canDelete: true,
        attachment: null,
        createdAtUnixMs: ts,
        createdByServerId: "7",
        createdByUsername: "researcher"
      },
      {
        id: JOB_NOTE_RECORDING_ID,
        sourceServerId: null,
        sourceAnnotationServerId: null,
        instrumentJobId: jobId,
        annotationType: "audio",
        text: "",
        role: "staff",
        order: 1,
        scratched: false,
        transcribed: true,
        transcription: "WEBVTT\n\n00:00:00.000 --> 00:00:04.000\nRan with the 60 min gradient.",
        language: "en",
        translation: null,
        canEdit: true,
        canDelete: true,
        attachment: { id: JOB_NOTE_RECORDING_ID, origin: "pendingLocal", fileExtension: "m4a" },
        createdAtUnixMs: ts + 1,
        createdByServerId: null,
        createdByUsername: null
      }
    ],
    pending_operations: [
      ...tables.pending_operations,
      {
        id: "10000000-0000-4000-8000-000000000052",
        sourcePlatform: "apple",
        operation: "createInstrumentJobFileNote",
        targetKind: "local",
        relatedId: JOB_NOTE_RECORDING_ID,
        payloadBase64: null,
        sourceState: "pending",
        dispatch: "paused",
        retryCount: 0,
        createdAtUnixMs: ts + 2,
        sequence: "4"
      }
    ]
  };
}

function generate() {
  const nodeVectorBytes = Buffer.from(NODE_VECTOR_B64, "base64");
  const androidEnvelopeBytes = Buffer.from(ANDROID_ENVELOPE_B64, "base64");
  const androidPayloadBytes = Buffer.from(ANDROID_PAYLOAD_B64, "base64");
  const androidBackupBytes = Buffer.from(ANDROID_BACKUP_B64, "base64");

  writeBin(POS_DIR, "envelope-node-vector.cupcakebackup", nodeVectorBytes);
  writeBin(POS_DIR, "envelope-android-vector.cupcakebackup", androidEnvelopeBytes);
  writeBin(POS_DIR, "payload-android-minimal.cuppay", androidPayloadBytes);
  writeBin(POS_DIR, "backup-android-minimal.cupcakebackup", androidBackupBytes);

  const full = buildFullNotebookSources();
  const fullPayload = packPayload(full.metadata, full.sources);
  const fullBackup = encryptEnvelope(fullPayload, TEST_PASSPHRASE, {
    salt: FIXED_SALT,
    noncePrefix: FIXED_NONCE
  });
  writeBin(POS_DIR, "notebook-full-v1.cupcakebackup", fullBackup);
  writeFixture(
    path.join(POS_DIR, "notebook-full-v1.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "apple",
        recordCounts: full.expectedCounts,
        attachmentsSha256: full.expectedAttachments,
        excludedAttachments: full.metadata.excludedAttachments
      },
      null,
      2
    ) + "\n"
  );

  const authored = buildFullNotebookSources(withAuthorship);
  const authoredPayload = packPayload(authored.metadata, authored.sources);
  const authoredBackup = encryptEnvelope(authoredPayload, TEST_PASSPHRASE, {
    salt: FIXED_SALT,
    noncePrefix: Buffer.from("c0c1c2c3c4c5c6c7", "hex")
  });
  writeBin(POS_DIR, "notebook-authorship-v1-1.cupcakebackup", authoredBackup);
  writeFixture(
    path.join(POS_DIR, "notebook-authorship-v1-1.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "apple",
        recordCounts: authored.expectedCounts,
        attachmentsSha256: authored.expectedAttachments,
        excludedAttachments: authored.metadata.excludedAttachments
      },
      null,
      2
    ) + "\n"
  );

  const bench = buildFullNotebookSources((tables) => withBenchValues(withAuthorship(tables)));
  const benchPayload = packPayload(bench.metadata, bench.sources);
  writeBin(
    POS_DIR,
    "notebook-bench-values-v1-2.cupcakebackup",
    encryptEnvelope(benchPayload, TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("c2c1c2c3c4c5c6c7", "hex")
    })
  );
  writeFixture(
    path.join(POS_DIR, "notebook-bench-values-v1-2.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "apple",
        recordCounts: bench.expectedCounts,
        attachmentsSha256: bench.expectedAttachments,
        excludedAttachments: bench.metadata.excludedAttachments
      },
      null,
      2
    ) + "\n"
  );

  const danglingBench = buildFullNotebookSources((tables) => withBenchValues(tables, "10000000-0000-4000-8000-000000000099"));
  writeBin(
    NEG_DIR,
    "notebook-dangling-session-annotation-table.cupcakebackup",
    encryptEnvelope(packPayload(danglingBench.metadata, danglingBench.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d4d1d2d3d4d5d6d7", "hex")
    })
  );

  const checklist = buildFullNotebookSources((tables) => withChecklistProgress(withBenchValues(withAuthorship(tables))));
  const checklistPayload = packPayload(checklist.metadata, checklist.sources);
  writeBin(
    POS_DIR,
    "notebook-checklist-progress-v1-3.cupcakebackup",
    encryptEnvelope(checklistPayload, TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("c3c1c2c3c4c5c6c7", "hex")
    })
  );
  writeFixture(
    path.join(POS_DIR, "notebook-checklist-progress-v1-3.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "apple",
        recordCounts: checklist.expectedCounts,
        attachmentsSha256: checklist.expectedAttachments,
        excludedAttachments: checklist.metadata.excludedAttachments
      },
      null,
      2
    ) + "\n"
  );

  const terms = buildFullNotebookSources((tables) =>
    withTranscriptionTerms(withChecklistProgress(withBenchValues(withAuthorship(tables))))
  );
  writeBin(
    POS_DIR,
    "notebook-dictation-terms-v1-4.cupcakebackup",
    encryptEnvelope(packPayload(terms.metadata, terms.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("c4c1c2c3c4c5c6c7", "hex")
    })
  );
  writeFixture(
    path.join(POS_DIR, "notebook-dictation-terms-v1-4.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "apple",
        recordCounts: terms.expectedCounts,
        attachmentsSha256: terms.expectedAttachments,
        excludedAttachments: terms.metadata.excludedAttachments
      },
      null,
      2
    ) + "\n"
  );

  const danglingTerm = buildFullNotebookSources((tables) =>
    withTranscriptionTerms(tables, { projectId: "10000000-0000-4000-8000-000000000098" })
  );
  writeBin(
    NEG_DIR,
    "notebook-dangling-transcription-term.cupcakebackup",
    encryptEnvelope(packPayload(danglingTerm.metadata, danglingTerm.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d5d1d2d3d4d5d6d7", "hex")
    })
  );

  const mismatchedTerm = buildFullNotebookSources((tables) => withTranscriptionTerms(tables, { protocolScope: "project" }));
  writeBin(
    NEG_DIR,
    "notebook-transcription-term-scope-mismatch.cupcakebackup",
    encryptEnvelope(packPayload(mismatchedTerm.metadata, mismatchedTerm.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d6d1d2d3d4d5d6d7", "hex")
    })
  );

  const jobNoteRecording = [{ id: JOB_NOTE_RECORDING_ID, data: JOB_NOTE_RECORDING_BYTES }];
  const jobNotes = buildFullNotebookSources(
    (tables) => withJobNotes(withTranscriptionTerms(withChecklistProgress(withBenchValues(withAuthorship(tables))))),
    jobNoteRecording
  );
  writeBin(
    POS_DIR,
    "notebook-job-notes-v1-5.cupcakebackup",
    encryptEnvelope(packPayload(jobNotes.metadata, jobNotes.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("c5c1c2c3c4c5c6c7", "hex")
    })
  );
  writeFixture(
    path.join(POS_DIR, "notebook-job-notes-v1-5.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "apple",
        recordCounts: jobNotes.expectedCounts,
        attachmentsSha256: jobNotes.expectedAttachments,
        excludedAttachments: jobNotes.metadata.excludedAttachments
      },
      null,
      2
    ) + "\n"
  );

  const danglingJobNote = buildFullNotebookSources(
    (tables) => withJobNotes(tables, { instrumentJobId: "10000000-0000-4000-8000-000000000097" }),
    jobNoteRecording
  );
  writeBin(
    NEG_DIR,
    "notebook-dangling-job-note.cupcakebackup",
    encryptEnvelope(packPayload(danglingJobNote.metadata, danglingJobNote.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d7d1d2d3d4d5d6d7", "hex")
    })
  );

  const unbundledJobNote = buildFullNotebookSources((tables) => withJobNotes(tables));
  writeBin(
    NEG_DIR,
    "notebook-job-note-missing-attachment.cupcakebackup",
    encryptEnvelope(packPayload(unbundledJobNote.metadata, unbundledJobNote.sources), TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d8d1d2d3d4d5d6d7", "hex")
    })
  );

  const minimalSources = [
    {
      kind: "records",
      identifier: "protocols",
      data: ndjson([
        {
          id: "20000000-0000-4000-8000-000000000001",
          title: "Minimal Protocol",
          enabled: true,
          isLocallyAuthored: true,
          createdAtUnixMs: 1765632000000,
          updatedAtUnixMs: 1765632000000,
          source: {},
          sections: []
        }
      ])
    },
    {
      kind: "records",
      identifier: "sessions",
      data: ndjson([
        {
          id: "20000000-0000-4000-8000-000000000002",
          enabled: true,
          status: "active",
          createdAtUnixMs: 1765632000000,
          protocolIds: ["20000000-0000-4000-8000-000000000001"],
          source: { protocolServerIds: [] }
        }
      ])
    }
  ];
  const minimalMetadata = {
    platform: "android",
    appVersion: "1.0.0",
    schemaVersion: "25",
    excludedAttachments: []
  };
  const minimalPayload = packPayload(minimalMetadata, minimalSources);
  const minimalBackup = encryptEnvelope(minimalPayload, TEST_PASSPHRASE, {
    salt: FIXED_SALT,
    noncePrefix: Buffer.from("b0b1b2b3b4b5b6b7", "hex")
  });
  writeBin(POS_DIR, "notebook-minimal-optional-omitted-v1.cupcakebackup", minimalBackup);
  writeFixture(
    path.join(POS_DIR, "notebook-minimal-optional-omitted-v1.expected.json"),
    JSON.stringify(
      {
        recordSchemaVersion: 1,
        platform: "android",
        recordCounts: { protocols: 1, sessions: 1 },
        attachmentsSha256: {},
        excludedAttachments: []
      },
      null,
      2
    ) + "\n"
  );

  // Negative envelope fixtures
  const tampered = Buffer.from(nodeVectorBytes);
  tampered[41] ^= 0x01;
  writeBin(NEG_DIR, "envelope-tampered-byte.cupcakebackup", tampered);

  writeBin(NEG_DIR, "envelope-truncated.cupcakebackup", nodeVectorBytes.subarray(0, nodeVectorBytes.length - 20));
  writeBin(NEG_DIR, "envelope-trailing-byte.cupcakebackup", Buffer.concat([nodeVectorBytes, Buffer.from([0x00])]));

  const unsupportedVer = Buffer.from(nodeVectorBytes);
  unsupportedVer[8] = 2;
  writeBin(NEG_DIR, "envelope-unsupported-version.cupcakebackup", unsupportedVer);

  const excessiveIter = Buffer.from(nodeVectorBytes);
  excessiveIter.writeUInt32BE(0xffffffff, 9);
  writeBin(NEG_DIR, "envelope-excessive-iterations.cupcakebackup", excessiveIter);

  const oversizedFrame = Buffer.from(nodeVectorBytes);
  oversizedFrame.writeUInt32BE(1_048_577, 37);
  writeBin(NEG_DIR, "envelope-oversized-frame.cupcakebackup", oversizedFrame);

  const twoChunkPlaintext = Buffer.concat([
    Buffer.alloc(1_048_576, 0x41),
    Buffer.alloc(1_048_576, 0x42),
    Buffer.from([1, 2, 3])
  ]);
  const twoChunkEnv = encryptEnvelope(twoChunkPlaintext, TEST_PASSPHRASE, {
    salt: FIXED_SALT,
    noncePrefix: Buffer.from("c0c1c2c3c4c5c6c7", "hex")
  });
  const frameLen = 4 + 1_048_576 + 16;
  const start = 37;
  const mid = start + frameLen;
  const end = mid + frameLen;
  const reordered = Buffer.concat([
    twoChunkEnv.subarray(0, start),
    twoChunkEnv.subarray(mid, end),
    twoChunkEnv.subarray(start, mid),
    twoChunkEnv.subarray(end)
  ]);
  writeBin(NEG_DIR, "envelope-reordered-chunks.cupcakebackup", reordered);

  // Negative payload fixtures
  const manifestLen = androidPayloadBytes.readUInt32BE(8);
  const manifestObj = JSON.parse(androidPayloadBytes.subarray(12, 12 + manifestLen).toString("utf8"));
  const bodyBytes = androidPayloadBytes.subarray(12 + manifestLen);

  function rebuildPayload(modManifest, body = bodyBytes) {
    const json = Buffer.from(JSON.stringify(modManifest), "utf8");
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(json.length, 0);
    return Buffer.concat([Buffer.from("CUPPAY01", "ascii"), lenBuf, json, body]);
  }

  const missingRsv = structuredClone(manifestObj);
  delete missingRsv.recordSchemaVersion;
  writeBin(NEG_DIR, "payload-missing-record-schema-version.cuppay", rebuildPayload(missingRsv));

  const newerRsv = structuredClone(manifestObj);
  newerRsv.recordSchemaVersion = 2;
  writeBin(NEG_DIR, "payload-unsupported-record-schema-version.cuppay", rebuildPayload(newerRsv));

  const traversal = structuredClone(manifestObj);
  traversal.entries[0].identifier = "../evil";
  writeBin(NEG_DIR, "payload-path-traversal.cuppay", rebuildPayload(traversal));

  const hashMismatch = Buffer.from(androidPayloadBytes);
  hashMismatch[hashMismatch.length - 1] ^= 0xff;
  writeBin(NEG_DIR, "payload-hash-mismatch.cuppay", hashMismatch);

  writeBin(NEG_DIR, "payload-truncated.cuppay", androidPayloadBytes.subarray(0, androidPayloadBytes.length - 1));
  writeBin(NEG_DIR, "payload-trailing-byte.cuppay", Buffer.concat([androidPayloadBytes, Buffer.from([0x00])]));

  const overlap = structuredClone(manifestObj);
  overlap.metadata.excludedAttachments = ["00000000-0000-0000-0000-000000000002"];
  writeBin(NEG_DIR, "payload-attachment-in-entries-and-excluded.cuppay", rebuildPayload(overlap));

  // Negative notebook semantic fixtures
  const unknownTablePayload = packPayload(minimalMetadata, [
    ...minimalSources,
    { kind: "records", identifier: "future_record_table", data: ndjson([{ id: "20000000-0000-4000-8000-000000000099" }]) }
  ]);
  writeBin(
    NEG_DIR,
    "notebook-unknown-record-type.cupcakebackup",
    encryptEnvelope(unknownTablePayload, TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d0d1d2d3d4d5d6d7", "hex")
    })
  );

  const dupPayload = packPayload(minimalMetadata, [
    {
      kind: "records",
      identifier: "projects",
      data: ndjson([
        { id: "30000000-0000-4000-8000-000000000001", name: "First", createdAtUnixMs: 1765632000000 },
        { id: "30000000-0000-4000-8000-000000000001", name: "Duplicate", createdAtUnixMs: 1765632000000 }
      ])
    }
  ]);
  writeBin(
    NEG_DIR,
    "notebook-duplicate-id.cupcakebackup",
    encryptEnvelope(dupPayload, TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d1d1d2d3d4d5d6d7", "hex")
    })
  );

  const danglingPayload = packPayload(minimalMetadata, [
    {
      kind: "records",
      identifier: "sessions",
      data: ndjson([
        {
          id: "30000000-0000-4000-8000-000000000002",
          enabled: true,
          status: "active",
          createdAtUnixMs: 1765632000000,
          protocolIds: ["30000000-0000-4000-8000-000000000099"],
          source: { protocolServerIds: [] }
        }
      ])
    }
  ]);
  writeBin(
    NEG_DIR,
    "notebook-dangling-reference.cupcakebackup",
    encryptEnvelope(danglingPayload, TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d2d1d2d3d4d5d6d7", "hex")
    })
  );

  const missingAttPayload = packPayload(minimalMetadata, [
    ...minimalSources,
    {
      kind: "records",
      identifier: "annotations",
      data: ndjson([
        {
          id: "30000000-0000-4000-8000-000000000003",
          sessionId: "20000000-0000-4000-8000-000000000002",
          annotationType: "image",
          text: "Missing photo",
          order: 0,
          scratched: false,
          createdAtUnixMs: 1765632000000,
          attachment: {
            id: "30000000-0000-4000-8000-000000000003",
            origin: "pendingLocal",
            fileExtension: "jpg"
          }
        }
      ])
    }
  ]);
  writeBin(
    NEG_DIR,
    "notebook-missing-pending-attachment.cupcakebackup",
    encryptEnvelope(missingAttPayload, TEST_PASSPHRASE, {
      salt: FIXED_SALT,
      noncePrefix: Buffer.from("d3d1d2d3d4d5d6d7", "hex")
    })
  );

  const catalog = {
    contractVersion: "1.5.0",
    envelopeVersion: 1,
    payloadVersion: 1,
    recordSchemaVersion: 1,
    positive: [
      {
        id: "envelope-node-vector",
        kind: "envelope",
        file: "positive/envelope-node-vector.cupcakebackup",
        passphrase: "Cupcake cafe\u0301 🧁",
        expectedPlaintextUtf8: "Offline notebook\n"
      },
      {
        id: "envelope-android-vector",
        kind: "envelope",
        file: "positive/envelope-android-vector.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedPlaintextUtf8: "Written by Cupcake on Android\n"
      },
      {
        id: "payload-android-minimal",
        kind: "payload",
        file: "positive/payload-android-minimal.cuppay",
        expectedPlatform: "android",
        expectedEntryPaths: [
          "records/sessions.ndjson",
          "attachments/00000000-0000-0000-0000-000000000002.bin"
        ]
      },
      {
        id: "backup-android-minimal",
        kind: "encrypted-payload",
        file: "positive/backup-android-minimal.cupcakebackup",
        passphrase: "test passphrase",
        expectedPlatform: "android",
        expectedEntryPaths: [
          "records/sessions.ndjson",
          "attachments/00000000-0000-0000-0000-000000000002.bin"
        ]
      },
      {
        id: "notebook-full-v1",
        kind: "notebook",
        file: "positive/notebook-full-v1.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-full-v1.expected.json"
      },
      {
        id: "notebook-minimal-optional-omitted-v1",
        kind: "notebook",
        file: "positive/notebook-minimal-optional-omitted-v1.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-minimal-optional-omitted-v1.expected.json"
      },
      {
        id: "notebook-authorship-v1-1",
        kind: "notebook",
        file: "positive/notebook-authorship-v1-1.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-authorship-v1-1.expected.json"
      },
      {
        id: "notebook-bench-values-v1-2",
        kind: "notebook",
        file: "positive/notebook-bench-values-v1-2.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-bench-values-v1-2.expected.json"
      },
      {
        id: "notebook-checklist-progress-v1-3",
        kind: "notebook",
        file: "positive/notebook-checklist-progress-v1-3.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-checklist-progress-v1-3.expected.json"
      },
      {
        id: "notebook-dictation-terms-v1-4",
        kind: "notebook",
        file: "positive/notebook-dictation-terms-v1-4.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-dictation-terms-v1-4.expected.json"
      },
      {
        id: "notebook-job-notes-v1-5",
        kind: "notebook",
        file: "positive/notebook-job-notes-v1-5.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedFile: "positive/notebook-job-notes-v1-5.expected.json"
      }
    ],
    negative: [
      {
        id: "envelope-wrong-passphrase",
        kind: "envelope",
        file: "positive/envelope-node-vector.cupcakebackup",
        passphrase: "wrong passphrase",
        expectedError: "authenticationFailed"
      },
      {
        id: "envelope-tampered-byte",
        kind: "envelope",
        file: "negative/envelope-tampered-byte.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedError: "authenticationFailed"
      },
      {
        id: "envelope-truncated",
        kind: "envelope",
        file: "negative/envelope-truncated.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedError: "malformedFile"
      },
      {
        id: "envelope-trailing-byte",
        kind: "envelope",
        file: "negative/envelope-trailing-byte.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedError: "malformedFile"
      },
      {
        id: "envelope-unsupported-version",
        kind: "envelope",
        file: "negative/envelope-unsupported-version.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedError: "unsupportedFormat"
      },
      {
        id: "envelope-excessive-iterations",
        kind: "envelope",
        file: "negative/envelope-excessive-iterations.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedError: "unsupportedFormat"
      },
      {
        id: "envelope-oversized-frame",
        kind: "envelope",
        file: "negative/envelope-oversized-frame.cupcakebackup",
        passphrase: "Cupcake café 🧁",
        expectedError: "malformedFile"
      },
      {
        id: "envelope-reordered-chunks",
        kind: "envelope",
        file: "negative/envelope-reordered-chunks.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "authenticationFailed"
      },
      {
        id: "payload-missing-record-schema-version",
        kind: "payload",
        file: "negative/payload-missing-record-schema-version.cuppay",
        expectedError: "invalidManifest"
      },
      {
        id: "payload-unsupported-record-schema-version",
        kind: "payload",
        file: "negative/payload-unsupported-record-schema-version.cuppay",
        expectedError: "unsupportedRecordSchema"
      },
      {
        id: "payload-path-traversal",
        kind: "payload",
        file: "negative/payload-path-traversal.cuppay",
        expectedError: "invalidManifest"
      },
      {
        id: "payload-hash-mismatch",
        kind: "payload",
        file: "negative/payload-hash-mismatch.cuppay",
        expectedError: "invalidContents"
      },
      {
        id: "payload-truncated",
        kind: "payload",
        file: "negative/payload-truncated.cuppay",
        expectedError: "invalidContents"
      },
      {
        id: "payload-trailing-byte",
        kind: "payload",
        file: "negative/payload-trailing-byte.cuppay",
        expectedError: "invalidContents"
      },
      {
        id: "payload-attachment-in-entries-and-excluded",
        kind: "payload",
        file: "negative/payload-attachment-in-entries-and-excluded.cuppay",
        expectedError: "invalidManifest"
      },
      {
        id: "notebook-unknown-record-type",
        kind: "notebook",
        file: "negative/notebook-unknown-record-type.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "unsupportedRecordType"
      },
      {
        id: "notebook-duplicate-id",
        kind: "notebook",
        file: "negative/notebook-duplicate-id.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "duplicateIdentifier"
      },
      {
        id: "notebook-dangling-reference",
        kind: "notebook",
        file: "negative/notebook-dangling-reference.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "danglingReference"
      },
      {
        id: "notebook-missing-pending-attachment",
        kind: "notebook",
        file: "negative/notebook-missing-pending-attachment.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "missingAttachment"
      },
      {
        id: "notebook-dangling-session-annotation-table",
        kind: "notebook",
        file: "negative/notebook-dangling-session-annotation-table.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "danglingReference"
      },
      {
        id: "notebook-dangling-transcription-term",
        kind: "notebook",
        file: "negative/notebook-dangling-transcription-term.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "danglingReference"
      },
      {
        id: "notebook-transcription-term-scope-mismatch",
        kind: "notebook",
        file: "negative/notebook-transcription-term-scope-mismatch.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "malformedBackup"
      },
      {
        id: "notebook-dangling-job-note",
        kind: "notebook",
        file: "negative/notebook-dangling-job-note.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "danglingReference"
      },
      {
        id: "notebook-job-note-missing-attachment",
        kind: "notebook",
        file: "negative/notebook-job-note-missing-attachment.cupcakebackup",
        passphrase: TEST_PASSPHRASE,
        expectedError: "missingAttachment"
      }
    ]
  };

  for (const item of [...catalog.positive, ...catalog.negative]) {
    item.introducedIn = INTRODUCED_IN[item.id] ?? "1.0.0";
  }
  fs.writeFileSync(path.join(ROOT, "fixtures", "v1", "manifest.json"), JSON.stringify(catalog, null, 2) + "\n");
  console.log(`Generated ${catalog.positive.length} positive and ${catalog.negative.length} negative v1 fixtures.`);
}

generate();
