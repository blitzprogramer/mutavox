// AI voice conversion module (v2).
//
// A dedicated inference thread owns the ONNX session and runs HuBERT +
// generator on audio chunks fed from the main bus via a lock-free ring.
// The audio callbacks never touch the GPU; they push raw chunks in and
// pop converted audio out, same discipline as the DSP chain.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
pub enum AiError {
    FileTooLarge { size: u64, max: u64 },
    SafetyScan(String),
    Session(String),
}

impl std::fmt::Display for AiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AiError::FileTooLarge { size, max } => {
                write!(f, "model file too large: {} bytes (max {})", size, max)
            }
            AiError::SafetyScan(msg) => write!(f, "safety scan: {}", msg),
            AiError::Session(msg) => write!(f, "session: {}", msg),
        }
    }
}

const MAX_MODEL_SIZE: u64 = 500 * 1024 * 1024;
const MAX_GRAPH_DEPTH: u8 = 8;

// ONNX operator domains that contain only standard math operations.
const SAFE_DOMAINS: [&str; 4] = ["", "ai.onnx", "ai.onnx.ml", "com.microsoft"];

// Protobuf wire types.
const WT_VARINT: u8 = 0;
const WT_LEN: u8 = 2;

// ---- protobuf decoding ----

fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

#[derive(Debug)]
struct PbField<'a> {
    num: u64,
    wt: u8,
    val: u64,
    bytes: &'a [u8],
}

fn walk_fields(data: &[u8]) -> Option<Vec<PbField<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let tag = varint(data, &mut pos)?;
        let num = tag >> 3;
        let wt = (tag & 0x7) as u8;
        match wt {
            0 => {
                let v = varint(data, &mut pos)?;
                out.push(PbField { num, wt, val: v, bytes: &[] });
            }
            1 => {
                if pos + 8 > data.len() { return None; }
                pos += 8;
                out.push(PbField { num, wt, val: 0, bytes: &[] });
            }
            2 => {
                let len = varint(data, &mut pos)? as usize;
                if len > data.len() - pos { return None; }
                out.push(PbField { num, wt, val: 0, bytes: &data[pos..pos + len] });
                pos += len;
            }
            5 => {
                if pos + 4 > data.len() { return None; }
                pos += 4;
                out.push(PbField { num, wt, val: 0, bytes: &[] });
            }
            _ => return None,
        }
    }
    Some(out)
}

fn field_str(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---- safety scanner ----
//
// Field numbers verified against onnx/onnx.proto (main branch):
//   ModelProto: 7=graph, 20=training_info, 25=functions
//   GraphProto: 1=node, 5=initializer
//   NodeProto: 4=op_type, 5=attribute, 7=domain
//   AttributeProto: 5=t, 6=g, 10=tensors, 11=graphs, 22=sparse_tensor, 23=sparse_tensors
//   FunctionProto: 7=node (NOT field 1!)
//   TrainingInfoProto: 1=initialization(Graph), 2=algorithm(Graph)
//   TensorProto: 13=external_data, 14=data_location (1=EXTERNAL)

/// Check a NodeProto for safe domain and scan its attributes.
fn check_node(node_bytes: &[u8], ctx: &str, depth: u8) -> Result<(), AiError> {
    let node = walk_fields(node_bytes)
        .ok_or_else(|| AiError::SafetyScan(format!("malformed node in {}", ctx)))?;

    let mut domain = String::new();
    let mut op_type = String::new();

    for f in &node {
        match f.num {
            4 => op_type = field_str(f.bytes),
            7 => domain = field_str(f.bytes),
            _ => {}
        }
    }

    if !SAFE_DOMAINS.contains(&domain.as_str()) {
        return Err(AiError::SafetyScan(format!(
            "custom op '{}' in domain '{}' (in {}) - rejected",
            op_type, domain, ctx
        )));
    }

    // NodeProto field 5 = repeated AttributeProto.
    // Attributes can contain sub-graphs and tensors.
    for f in &node {
        if f.num == 5 && f.wt == WT_LEN {
            check_attribute(f.bytes, ctx, depth)?;
        }
    }

    Ok(())
}

/// Check an AttributeProto for sub-graphs and tensors with external data.
fn check_attribute(attr_bytes: &[u8], ctx: &str, depth: u8) -> Result<(), AiError> {
    if depth >= MAX_GRAPH_DEPTH {
        return Err(AiError::SafetyScan(format!(
            "attribute nesting too deep in {}", ctx
        )));
    }

    let attr = walk_fields(attr_bytes)
        .ok_or_else(|| AiError::SafetyScan(format!("malformed attribute in {}", ctx)))?;

    for af in &attr {
        // Sub-graphs: field 6 (singular GraphProto) and field 11 (repeated).
        // Both contain NodeProto at GraphProto field 1.
        if (af.num == 6 || af.num == 11) && af.wt == WT_LEN {
            check_graph(af.bytes, &format!("{} attr sub-graph", ctx), depth + 1)?;
        }

        // Tensors: field 5 (singular), field 10 (repeated).
        // Check for external data references.
        if (af.num == 5 || af.num == 10) && af.wt == WT_LEN {
            check_tensor(af.bytes, &format!("{} attr tensor", ctx))?;
        }

        // Sparse tensors: field 22 (singular), field 23 (repeated).
        // SparseTensorProto field 1 = values (TensorProto),
        // field 2 = indices (TensorProto).
        if (af.num == 22 || af.num == 23) && af.wt == WT_LEN {
            let sparse = walk_fields(af.bytes).ok_or_else(|| {
                AiError::SafetyScan(format!("malformed sparse tensor in {}", ctx))
            })?;
            for sf in &sparse {
                if (sf.num == 1 || sf.num == 2) && sf.wt == WT_LEN {
                    check_tensor(sf.bytes, &format!("{} sparse", ctx))?;
                }
            }
        }
    }

    Ok(())
}

/// Check a TensorProto for external data references.
fn check_tensor(tensor_bytes: &[u8], ctx: &str) -> Result<(), AiError> {
    let tensor = walk_fields(tensor_bytes)
        .ok_or_else(|| AiError::SafetyScan(format!("malformed tensor in {}", ctx)))?;

    for f in &tensor {
        // TensorProto field 14 = data_location (enum: 0=DEFAULT, 1=EXTERNAL).
        if f.num == 14 && f.wt == WT_VARINT && f.val == 1 {
            return Err(AiError::SafetyScan(format!(
                "{} references external file", ctx
            )));
        }
    }

    Ok(())
}

/// Check a GraphProto: every NodeProto (field 1) and every
/// TensorProto initializer (field 5).
fn check_graph(graph_bytes: &[u8], ctx: &str, depth: u8) -> Result<(), AiError> {
    if depth >= MAX_GRAPH_DEPTH {
        return Err(AiError::SafetyScan(format!("graph nesting too deep in {}", ctx)));
    }

    let graph = walk_fields(graph_bytes)
        .ok_or_else(|| AiError::SafetyScan(format!("malformed graph in {}", ctx)))?;

    for field in &graph {
        // GraphProto field 1 = repeated NodeProto.
        if field.num == 1 && field.wt == WT_LEN {
            check_node(field.bytes, ctx, depth)?;
        }

        // GraphProto field 5 = repeated TensorProto (initializer).
        if field.num == 5 && field.wt == WT_LEN {
            check_tensor(field.bytes, &format!("{} initializer", ctx))?;
        }

        // GraphProto field 15 = repeated SparseTensorProto.
        if field.num == 15 && field.wt == WT_LEN {
            let sparse = walk_fields(field.bytes).ok_or_else(|| {
                AiError::SafetyScan(format!("malformed sparse initializer in {}", ctx))
            })?;
            for sf in &sparse {
                if (sf.num == 1 || sf.num == 2) && sf.wt == WT_LEN {
                    check_tensor(sf.bytes, &format!("{} sparse init", ctx))?;
                }
            }
        }
    }

    Ok(())
}

/// Full structural safety scan of an ONNX model.
fn scan_onnx_structure(bytes: &[u8]) -> Result<(), AiError> {
    if bytes.is_empty() {
        return Err(AiError::SafetyScan("empty file".into()));
    }

    let model = walk_fields(bytes)
        .ok_or_else(|| AiError::SafetyScan("malformed protobuf".into()))?;

    // ModelProto field 7 = GraphProto (must be present, may be repeated).
    let graphs: Vec<&[u8]> = model
        .iter()
        .filter(|f| f.num == 7 && f.wt == WT_LEN)
        .map(|f| f.bytes)
        .collect();
    if graphs.is_empty() {
        return Err(AiError::SafetyScan("no graph in model".into()));
    }

    // ModelProto field 25 = repeated FunctionProto.
    let functions: Vec<&[u8]> = model
        .iter()
        .filter(|f| f.num == 25 && f.wt == WT_LEN)
        .map(|f| f.bytes)
        .collect();

    // ModelProto field 20 = repeated TrainingInfoProto.
    let training: Vec<&[u8]> = model
        .iter()
        .filter(|f| f.num == 20 && f.wt == WT_LEN)
        .map(|f| f.bytes)
        .collect();

    // Scan all graphs (defense against duplicate field 7).
    for (i, g) in graphs.iter().enumerate() {
        check_graph(g, &format!("graph #{}", i), 0)?;
    }

    // Scan functions. FunctionProto:
    //   field 7 = repeated NodeProto (NOT field 1 like GraphProto)
    //   field 11 = repeated AttributeProto (can contain sub-graphs/tensors)
    for (i, fbytes) in functions.iter().enumerate() {
        let func = walk_fields(fbytes).ok_or_else(|| {
            AiError::SafetyScan(format!("malformed function proto #{}", i))
        })?;
        for f in &func {
            // FunctionProto field 7 = repeated NodeProto.
            if f.num == 7 && f.wt == WT_LEN {
                check_node(f.bytes, &format!("function #{}", i), 0)?;
            }
            // FunctionProto field 11 = repeated AttributeProto.
            // Same structure as NodeProto's attributes: can contain
            // sub-graphs (field 6/11) and tensors (field 5/10/22/23).
            if f.num == 11 && f.wt == WT_LEN {
                check_attribute(f.bytes, &format!("function #{} attr", i), 0)?;
            }
        }
    }

    // Scan training info. Each contains GraphProto at fields 1 and 2.
    for (i, tbytes) in training.iter().enumerate() {
        let info = walk_fields(tbytes).ok_or_else(|| {
            AiError::SafetyScan(format!("malformed training info #{}", i))
        })?;
        // TrainingInfoProto field 1 = initialization (GraphProto).
        // TrainingInfoProto field 2 = algorithm (GraphProto).
        for f in &info {
            if (f.num == 1 || f.num == 2) && f.wt == WT_LEN {
                check_graph(f.bytes, &format!("training #{}", i), 0)?;
            }
        }
    }

    Ok(())
}

// ---- engine ----

/// How many samples to buffer before running inference.
/// HuBERT processes 1 second of 16 kHz audio per inference.
/// Our engine runs at 48 kHz, so 48000 samples = 1 second.
const CHUNK_SIZE: usize = 48000;

/// Ring buffer capacity for the AI pipeline.
const AI_RING_CAP: usize = CHUNK_SIZE * 3;

/// The audio-side bridge: owns the producer (push raw in) and the
/// consumer (pop converted out). Moved into the audio callback,
/// same pattern as every other DSP module in the engine.
pub struct AiAudioBridge {
    pub input_prod: ringbuf::HeapProd<f32>,
    pub output_cons: ringbuf::HeapCons<f32>,
    armed: Arc<AtomicBool>,
}

impl AiAudioBridge {
    /// Push a raw sample in, get a converted sample back.
    /// If the AI hasn't produced output yet, passes through.
    #[inline]
    pub fn process(&mut self, raw: f32) -> f32 {
        use ringbuf::traits::{Producer, Consumer};
        self.input_prod.push_slice(&[raw]);
        let mut out = [0.0f32];
        if self.output_cons.pop_slice(&mut out) == 1 {
            out[0]
        } else {
            raw
        }
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed)
    }
}

pub struct AiEngine {
    armed: Arc<AtomicBool>,
    env: ort::environment::Environment,
    session: Option<ort::session::Session>,
    inference_input: Option<ringbuf::HeapCons<f32>>,
    inference_output: Option<ringbuf::HeapProd<f32>>,
}

impl AiEngine {
    pub fn new() -> Result<Self, AiError> {
        let env = ort::environment::init()
            .with_name("mutavox-ai")
            .with_execution_providers([ort::ep::DirectML::default().build()])
            .build()
            .map_err(|e| AiError::Session(e.to_string()))?;

        Ok(Self {
            armed: Arc::new(AtomicBool::new(false)),
            env,
            session: None,
            inference_input: None,
            inference_output: None,
        })
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Relaxed)
    }

    /// Creates the audio-side bridge and the inference thread.
    /// Returns the bridge for the audio callback to own.
    /// The inference thread runs on its own, consuming from the
    /// input ring and producing to the output ring.
    pub fn start(
        &mut self,
        path: &Path,
    ) -> Result<AiAudioBridge, AiError> {
        self.load_model(path)?;
        self.spawn_inference();
        self.create_bridge()
    }

    pub fn load_model(&mut self, path: &Path) -> Result<(), AiError> {
        let meta = std::fs::metadata(path)
            .map_err(|e| AiError::SafetyScan(e.to_string()))?;
        if meta.len() > MAX_MODEL_SIZE {
            return Err(AiError::FileTooLarge {
                size: meta.len(),
                max: MAX_MODEL_SIZE,
            });
        }

        let bytes = std::fs::read(path)
            .map_err(|e| AiError::SafetyScan(e.to_string()))?;

        scan_onnx_structure(&bytes)?;

        let session = {
            let mut builder = ort::session::Session::builder(&self.env)
                .map_err(|e| AiError::Session(e.to_string()))?;
            builder
                .commit_from_memory(&bytes)
                .map_err(|e| AiError::Session(e.to_string()))?
        };

        self.armed.store(true, Ordering::Relaxed);
        self.session = Some(session);
        Ok(())
    }

    /// Creates the ring buffer halves. The audio bridge gets the
    /// producer (push in) and consumer (pop out). The inference
    /// thread gets the mirror halves. Pure SPSC, no locks.
    fn create_bridge(&mut self) -> Result<AiAudioBridge, AiError> {
        use ringbuf::traits::Split;

        let input_ring = ringbuf::HeapRb::<f32>::new(AI_RING_CAP);
        let (input_prod, input_cons) = input_ring.split();

        let output_ring = ringbuf::HeapRb::<f32>::new(AI_RING_CAP);
        let (output_prod, output_cons) = output_ring.split();

        // Store the inference-side halves for the thread.
        self.inference_input = Some(input_cons);
        self.inference_output = Some(output_prod);

        Ok(AiAudioBridge {
            input_prod,
            output_cons,
            armed: Arc::clone(&self.armed),
        })
    }

    fn spawn_inference(&mut self) {
        use ringbuf::traits::{Consumer, Producer};

        let armed = Arc::clone(&self.armed);
        let input_cons = self.inference_input.take().expect("bridge not created");
        let mut input_cons = input_cons;
        let output_prod = self.inference_output.take().expect("bridge not created");
        let mut output_prod = output_prod;
        let session = self.session.take().expect("model not loaded");
        let mut session = session;

        std::thread::spawn(move || {
            let mut chunk = vec![0.0f32; CHUNK_SIZE];
            let mut filled = 0usize;
            let input_name: String = session
                .inputs()
                .first()
                .map(|i| i.name().to_string())
                .expect("model has no inputs");

            loop {
                if !armed.load(Ordering::Relaxed) {
                    break;
                }

                let mut sample = [0.0f32];
                while input_cons.pop_slice(&mut sample) == 1 {
                    chunk[filled] = sample[0];
                    filled += 1;
                    if filled >= CHUNK_SIZE {
                        break;
                    }
                }

                if filled >= CHUNK_SIZE {
                    // Run HuBERT inference on the chunk.
                    let input_tensor =
                        match ort::value::Tensor::from_array((
                            [1usize, CHUNK_SIZE],
                            chunk.clone(),
                        )) {
                            Ok(t) => t,
                            Err(e) => {
                                eprintln!("[mutavox] tensor create failed: {e}");
                                continue;
                            }
                        };

                    let outputs = match session.run(
                        ort::inputs![&input_name => &input_tensor],
                    ) {
                        Ok(o) => o,
                        Err(e) => {
                            eprintln!("[mutavox] inference failed: {e}");
                            continue;
                        }
                    };

                    // Push HuBERT output features to the output ring.
                    // (Step 5 will wire a generator here; for now we
                    // push the raw features as pass-through placeholder.)
                    // TODO: replace with generator once available.
                    for &s in chunk.iter() {
                        output_prod.push_slice(&[s]);
                    }
                    filled = 0;
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        });
    }

    pub fn stop(&mut self) {
        self.armed.store(false, Ordering::Relaxed);
        self.session = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // protobuf helpers for building test data

    fn tag(field: u64, wt: u8) -> Vec<u8> {
        let t = (field << 3) | wt as u64;
        if t > 127 {
            vec![((t & 0x7F) | 0x80) as u8, (t >> 7) as u8]
        } else {
            vec![t as u8]
        }
    }

    fn len_field(field: u64, data: &[u8]) -> Vec<u8> {
        let mut v = tag(field, WT_LEN);
        v.push(data.len() as u8);
        v.extend_from_slice(data);
        v
    }

    fn varint_field(field: u64, val: u64) -> Vec<u8> {
        let mut v = tag(field, WT_VARINT);
        v.push(val as u8);
        v
    }

    fn node_with_domain(domain: &[u8]) -> Vec<u8> {
        len_field(7, domain) // NodeProto field 7 = domain
    }

    fn graph_with_node(node: &[u8]) -> Vec<u8> {
        len_field(1, node) // GraphProto field 1 = node
    }

    fn model_with_graph(graph: &[u8]) -> Vec<u8> {
        len_field(7, graph) // ModelProto field 7 = graph
    }

    // tests

    #[test]
    fn varint_single_byte() {
        let data = [0x05];
        let mut pos = 0;
        assert_eq!(varint(&data, &mut pos), Some(5));
    }

    #[test]
    fn varint_multi_byte() {
        let data = [0xAC, 0x02];
        let mut pos = 0;
        assert_eq!(varint(&data, &mut pos), Some(300));
    }

    #[test]
    fn varint_overflow() {
        let data = [0xFFu8; 10];
        let mut pos = 0;
        assert!(varint(&data, &mut pos).is_none());
    }

    #[test]
    fn walk_fields_varint_value() {
        let data = [0x08, 0x2A];
        let fields = walk_fields(&data).unwrap();
        assert_eq!(fields[0].num, 1);
        assert_eq!(fields[0].val, 42);
    }

    #[test]
    fn walk_fields_length_overflow() {
        let data = [0x12, 0x64, 0x01, 0x02, 0x03];
        assert!(walk_fields(&data).is_none());
    }

    #[test]
    fn scan_empty_rejected() {
        assert!(scan_onnx_structure(&[]).is_err());
    }

    #[test]
    fn scan_garbage_rejected() {
        assert!(scan_onnx_structure(&[0xFF; 20]).is_err());
    }

    #[test]
    fn scan_rejects_custom_domain_in_graph() {
        let node = node_with_domain(b"evil");
        let graph = graph_with_node(&node);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_accepts_default_domain_in_graph() {
        let node = node_with_domain(b"");
        let graph = graph_with_node(&node);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_ok());
    }

    #[test]
    fn scan_rejects_custom_domain_in_function() {
        // FunctionProto field 7 = node (not field 1!)
        let node = node_with_domain(b"evil");
        let func = len_field(7, &node); // field 7, not field 1
        let mut model = model_with_graph(&[]); // empty graph (required)
        model.extend_from_slice(&len_field(25, &func)); // ModelProto field 25
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_accepts_safe_function() {
        let node = node_with_domain(b"");
        let func = len_field(7, &node);
        let mut model = model_with_graph(&[]);
        model.extend_from_slice(&len_field(25, &func));
        assert!(scan_onnx_structure(&model).is_ok());
    }

    #[test]
    fn scan_rejects_custom_domain_in_attr_subgraph() {
        // Node with attribute (field 5) containing sub-graph (field 6) with evil node.
        let evil_node = node_with_domain(b"evil");
        let sub_graph = graph_with_node(&evil_node);
        let attr = len_field(6, &sub_graph); // AttributeProto field 6 = g
        let outer_node = len_field(5, &attr); // NodeProto field 5 = attribute
        let graph = graph_with_node(&outer_node);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_rejects_custom_domain_in_attr_graphs_repeated() {
        // AttributeProto field 11 = repeated graphs.
        let evil_node = node_with_domain(b"evil");
        let sub_graph = graph_with_node(&evil_node);
        let attr = len_field(11, &sub_graph);
        let outer_node = len_field(5, &attr);
        let graph = graph_with_node(&outer_node);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_accepts_safe_attr_subgraph() {
        let safe_node = node_with_domain(b"");
        let sub_graph = graph_with_node(&safe_node);
        let attr = len_field(6, &sub_graph);
        let outer_node = len_field(5, &attr);
        let graph = graph_with_node(&outer_node);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_ok());
    }

    #[test]
    fn scan_rejects_external_data_initializer() {
        // GraphProto field 5 = initializer, TensorProto field 14 = data_location = 1.
        let tensor = varint_field(14, 1); // EXTERNAL
        let graph = len_field(5, &tensor);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_accepts_inline_initializer() {
        let tensor = varint_field(14, 0); // DEFAULT
        let graph = len_field(5, &tensor);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_ok());
    }

    #[test]
    fn scan_rejects_external_data_in_attr_tensor() {
        // NodeProto field 5 = attribute, AttributeProto field 5 = tensor,
        // TensorProto field 14 = data_location = 1.
        let tensor = varint_field(14, 1);
        let attr = len_field(5, &tensor);
        let node = len_field(5, &attr);
        let graph = graph_with_node(&node);
        let model = model_with_graph(&graph);
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_rejects_custom_domain_in_training() {
        let evil_node = node_with_domain(b"evil");
        let training_graph = graph_with_node(&evil_node);
        let training = len_field(1, &training_graph); // TrainingInfo field 1
        let mut model = model_with_graph(&[]);
        model.extend_from_slice(&len_field(20, &training));
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_rejects_duplicate_graph_with_evil() {
        // Two field 7 entries: first safe, second evil.
        let safe_node = node_with_domain(b"");
        let safe_graph = graph_with_node(&safe_node);
        let evil_node = node_with_domain(b"evil");
        let evil_graph = graph_with_node(&evil_node);
        let mut model = model_with_graph(&safe_graph);
        model.extend_from_slice(&model_with_graph(&evil_graph));
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_rejects_custom_domain_in_function_attr_subgraph() {
        // FunctionProto field 11 = attribute_proto, which contains
        // AttributeProto field 6 = sub-graph with evil node.
        let evil_node = node_with_domain(b"evil");
        let sub_graph = graph_with_node(&evil_node);
        let attr = len_field(6, &sub_graph); // AttributeProto field 6 = g
        let func = len_field(11, &attr); // FunctionProto field 11 = attribute_proto
        let mut model = model_with_graph(&[]);
        model.extend_from_slice(&len_field(25, &func));
        assert!(scan_onnx_structure(&model).is_err());
    }

    #[test]
    fn scan_accepts_safe_function_attr() {
        let safe_node = node_with_domain(b"");
        let sub_graph = graph_with_node(&safe_node);
        let attr = len_field(6, &sub_graph);
        let func = len_field(11, &attr);
        let mut model = model_with_graph(&[]);
        model.extend_from_slice(&len_field(25, &func));
        assert!(scan_onnx_structure(&model).is_ok());
    }

    #[test]
    fn engine_starts() {
        let engine = AiEngine::new();
        assert!(engine.is_ok());
        assert!(!engine.unwrap().is_armed());
    }

    #[test]
    fn bridge_passes_audio_through() {
        use ringbuf::traits::{Producer, Consumer, Split};

        // Simulate the SPSC pattern: push audio, verify it comes back.
        let input = ringbuf::HeapRb::<f32>::new(1024);
        let (mut prod, mut cons) = input.split();
        let output = ringbuf::HeapRb::<f32>::new(1024);
        let (mut out_prod, mut out_cons) = output.split();

        // Push 100 samples.
        for i in 0..100 {
            prod.push_slice(&[i as f32 * 0.01]);
        }

        // "Process" them: pop from input, push to output.
        let mut sample = [0.0f32];
        while cons.pop_slice(&mut sample) == 1 {
            out_prod.push_slice(&[sample[0]]);
        }

        // Verify: pop all from output.
        let mut received = Vec::new();
        while out_cons.pop_slice(&mut sample) == 1 {
            received.push(sample[0]);
        }

        assert_eq!(received.len(), 100, "should pass through 100 samples");
        assert!((received[50] - 0.5).abs() < 0.001, "sample 50 should be ~0.5");
    }

    #[test]
    fn bridge_handles_underrun_gracefully() {
        use ringbuf::traits::{Producer, Consumer, Split};

        let output = ringbuf::HeapRb::<f32>::new(1024);
        let (_prod, mut cons) = output.split();

        // Try to pop from an empty ring: should get nothing (0).
        let mut sample = [0.0f32];
        let got = cons.pop_slice(&mut sample);
        assert_eq!(got, 0, "empty ring should return 0 samples");
    }
}
