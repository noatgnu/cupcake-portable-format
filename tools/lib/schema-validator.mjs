function resolveRef(rootSchema, ref) {
  if (!ref.startsWith("#/")) {
    throw new Error(`Unsupported external $ref: ${ref}`);
  }
  const parts = ref.slice(2).split("/");
  let current = rootSchema;
  for (const part of parts) {
    if (!current || typeof current !== "object" || !(part in current)) {
      throw new Error(`Unresolved $ref: ${ref}`);
    }
    current = current[part];
  }
  return current;
}

function matchesSingleType(value, expectedType) {
  switch (expectedType) {
    case "null":
      return value === null;
    case "boolean":
      return typeof value === "boolean";
    case "string":
      return typeof value === "string";
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "array":
      return Array.isArray(value);
    case "object":
      return value !== null && typeof value === "object" && !Array.isArray(value);
    default:
      return false;
  }
}

function validateNode(value, schema, rootSchema, path, errors) {
  if (schema.$ref) {
    const target = resolveRef(rootSchema, schema.$ref);
    validateNode(value, target, rootSchema, path, errors);
    return;
  }

  if ("const" in schema) {
    if (value !== schema.const) {
      errors.push(`${path}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
    }
  }

  if (schema.enum) {
    if (!schema.enum.includes(value)) {
      errors.push(`${path}: value ${JSON.stringify(value)} not in enum ${JSON.stringify(schema.enum)}`);
    }
  }

  if (schema.type) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowed.some((t) => matchesSingleType(value, t))) {
      errors.push(`${path}: expected type ${JSON.stringify(schema.type)}, got ${value === null ? "null" : typeof value}`);
      return;
    }
  }

  if (schema.oneOf) {
    let matches = 0;
    for (const branch of schema.oneOf) {
      const branchErrors = [];
      validateNode(value, branch, rootSchema, path, branchErrors);
      if (branchErrors.length === 0) {
        matches += 1;
      }
    }
    if (matches !== 1) {
      errors.push(`${path}: expected exactly 1 oneOf branch to match, matched ${matches}`);
    }
  }

  if (typeof value === "string") {
    if (schema.pattern) {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) {
        errors.push(`${path}: string ${JSON.stringify(value)} failed pattern ${schema.pattern}`);
      }
    }
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      errors.push(`${path}: string length ${value.length} exceeds maxLength ${schema.maxLength}`);
    }
    if (schema.contentEncoding === "base64") {
      if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
        errors.push(`${path}: string is not valid canonical base64`);
      }
    }
  }

  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      errors.push(`${path}: number ${value} is less than minimum ${schema.minimum}`);
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      errors.push(`${path}: number ${value} exceeds maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value) && schema.items) {
    for (let i = 0; i < value.length; i += 1) {
      validateNode(value[i], schema.items, rootSchema, `${path}[${i}]`, errors);
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!(reqKey in value)) {
          errors.push(`${path}: missing required property ${reqKey}`);
        }
      }
    }
    if (schema.properties) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (key in value) {
          validateNode(value[key], propSchema, rootSchema, `${path}.${key}`, errors);
        }
      }
    }
    if (schema.if) {
      const ifErrors = [];
      validateNode(value, schema.if, rootSchema, path, ifErrors);
      if (ifErrors.length === 0 && schema.then) {
        validateNode(value, schema.then, rootSchema, path, errors);
      } else if (ifErrors.length > 0 && schema.else) {
        validateNode(value, schema.else, rootSchema, path, errors);
      }
    }
  }
}

export function validateAgainstSchema(value, schema, label = "$") {
  const errors = [];
  validateNode(value, schema, schema, label, errors);
  return errors;
}
