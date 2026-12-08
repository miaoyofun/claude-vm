import { createHash } from 'node:crypto';
import { OsPersonaSchema, type DisplayIdentity, type OsPersona } from '@claudedeck/shared';

export interface HardwareCatalogEntry {
  vendor: 'Lenovo' | 'Dell' | 'HP' | 'ASRock';
  model: string;
  shortCode: string;
  category: 'laptop' | 'desktop' | 'workstation' | 'motherboard';
}

export interface AudioCatalogEntry {
  vendor: string;
  model: string;
  sinkPrefix: string;
  description: string;
}

export const HARDWARE_CATALOG: readonly HardwareCatalogEntry[] = [
  // Lenovo (20 models)
  { vendor: 'Lenovo', model: 'ThinkPad T14 Gen 3', shortCode: 'T14G3', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad T14 Gen 4', shortCode: 'T14G4', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad T14 Gen 5', shortCode: 'T14G5', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad T14s Gen 4', shortCode: 'T14SG4', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad T16 Gen 2', shortCode: 'T16G2', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad T16 Gen 3', shortCode: 'T16G3', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad X1 Carbon Gen 11', shortCode: 'X1CG11', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad X1 Carbon Gen 12', shortCode: 'X1CG12', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad X13 Gen 4', shortCode: 'X13G4', category: 'laptop' },
  { vendor: 'Lenovo', model: 'ThinkPad P14s Gen 4', shortCode: 'P14SG4', category: 'workstation' },
  { vendor: 'Lenovo', model: 'ThinkPad P14s Gen 5', shortCode: 'P14SG5', category: 'workstation' },
  { vendor: 'Lenovo', model: 'ThinkPad P16s Gen 2', shortCode: 'P16SG2', category: 'workstation' },
  { vendor: 'Lenovo', model: 'ThinkPad P1 Gen 6', shortCode: 'TP1G6', category: 'workstation' },
  { vendor: 'Lenovo', model: 'ThinkCentre M70q Gen 4', shortCode: 'M70QG4', category: 'desktop' },
  { vendor: 'Lenovo', model: 'ThinkCentre M70q Gen 5', shortCode: 'M70QG5', category: 'desktop' },
  { vendor: 'Lenovo', model: 'ThinkCentre M90q Gen 4', shortCode: 'M90QG4', category: 'desktop' },
  { vendor: 'Lenovo', model: 'ThinkCentre M90s Gen 4', shortCode: 'M90SG4', category: 'desktop' },
  { vendor: 'Lenovo', model: 'ThinkStation P3 Tiny', shortCode: 'TSP3T', category: 'workstation' },
  { vendor: 'Lenovo', model: 'Legion Slim 5 16APH8', shortCode: 'LGS516', category: 'laptop' },
  { vendor: 'Lenovo', model: 'Legion Pro 5 16IRX9', shortCode: 'LGP516', category: 'laptop' },

  // Dell (18 models)
  { vendor: 'Dell', model: 'Latitude 5440', shortCode: 'LAT5440', category: 'laptop' },
  { vendor: 'Dell', model: 'Latitude 5450', shortCode: 'LAT5450', category: 'laptop' },
  { vendor: 'Dell', model: 'Latitude 5540', shortCode: 'LAT5540', category: 'laptop' },
  { vendor: 'Dell', model: 'Latitude 5550', shortCode: 'LAT5550', category: 'laptop' },
  { vendor: 'Dell', model: 'Latitude 7340', shortCode: 'LAT7340', category: 'laptop' },
  { vendor: 'Dell', model: 'Latitude 7440', shortCode: 'LAT7440', category: 'laptop' },
  { vendor: 'Dell', model: 'Latitude 7450', shortCode: 'LAT7450', category: 'laptop' },
  { vendor: 'Dell', model: 'OptiPlex Micro 7010', shortCode: 'OPT7010', category: 'desktop' },
  { vendor: 'Dell', model: 'OptiPlex Micro 7020', shortCode: 'OPT7020', category: 'desktop' },
  { vendor: 'Dell', model: 'OptiPlex SFF 7010', shortCode: 'OPTS701', category: 'desktop' },
  { vendor: 'Dell', model: 'OptiPlex Tower 7020', shortCode: 'OPTT702', category: 'desktop' },
  { vendor: 'Dell', model: 'Precision 3480', shortCode: 'PRC3480', category: 'workstation' },
  { vendor: 'Dell', model: 'Precision 3581', shortCode: 'PRC3581', category: 'workstation' },
  { vendor: 'Dell', model: 'Precision 3591', shortCode: 'PRC3591', category: 'workstation' },
  { vendor: 'Dell', model: 'Precision 5480', shortCode: 'PRC5480', category: 'workstation' },
  { vendor: 'Dell', model: 'Precision 5680', shortCode: 'PRC5680', category: 'workstation' },
  { vendor: 'Dell', model: 'XPS 13 9340', shortCode: 'XPS9340', category: 'laptop' },
  { vendor: 'Dell', model: 'XPS 15 9530', shortCode: 'XPS9530', category: 'laptop' },

  // HP (16 models)
  { vendor: 'HP', model: 'EliteBook 840 G10', shortCode: 'ELB840', category: 'laptop' },
  { vendor: 'HP', model: 'EliteBook 840 G11', shortCode: 'ELB840B', category: 'laptop' },
  { vendor: 'HP', model: 'EliteBook 845 G10', shortCode: 'ELB845', category: 'laptop' },
  { vendor: 'HP', model: 'EliteBook 860 G10', shortCode: 'ELB860', category: 'laptop' },
  { vendor: 'HP', model: 'EliteBook 865 G10', shortCode: 'ELB865', category: 'laptop' },
  { vendor: 'HP', model: 'EliteBook 1040 G10', shortCode: 'ELB1040', category: 'laptop' },
  { vendor: 'HP', model: 'EliteBook 1040 G11', shortCode: 'ELB104B', category: 'laptop' },
  { vendor: 'HP', model: 'ZBook Firefly 14 G10', shortCode: 'ZBF14G', category: 'workstation' },
  { vendor: 'HP', model: 'ZBook Firefly 16 G10', shortCode: 'ZBF16G', category: 'workstation' },
  { vendor: 'HP', model: 'ZBook Power 15.6 G10', shortCode: 'ZBP15G', category: 'workstation' },
  { vendor: 'HP', model: 'ZBook Power 16 G11', shortCode: 'ZBP16G', category: 'workstation' },
  { vendor: 'HP', model: 'ProDesk 400 G9 Mini', shortCode: 'PRD400', category: 'desktop' },
  { vendor: 'HP', model: 'Pro Mini 400 G9', shortCode: 'PRM400', category: 'desktop' },
  { vendor: 'HP', model: 'EliteDesk 800 G9 Mini', shortCode: 'ELD800', category: 'desktop' },
  { vendor: 'HP', model: 'Elite Mini 800 G9', shortCode: 'ELM800', category: 'desktop' },
  { vendor: 'HP', model: 'Elite SFF 800 G9', shortCode: 'ELS800', category: 'desktop' },

  // ASRock Motherboards (14 models)
  { vendor: 'ASRock', model: 'B650M Pro RS', shortCode: 'B650MPR', category: 'motherboard' },
  { vendor: 'ASRock', model: 'B650M PG Riptide', shortCode: 'B650MPG', category: 'motherboard' },
  { vendor: 'ASRock', model: 'B650M-HDV/M.2', shortCode: 'B650MHD', category: 'motherboard' },
  {
    vendor: 'ASRock',
    model: 'B650E Steel Legend WiFi',
    shortCode: 'B650ESL',
    category: 'motherboard',
  },
  { vendor: 'ASRock', model: 'B760M Pro RS', shortCode: 'B760MPR', category: 'motherboard' },
  {
    vendor: 'ASRock',
    model: 'B760M Steel Legend WiFi',
    shortCode: 'B760MSL',
    category: 'motherboard',
  },
  { vendor: 'ASRock', model: 'B760M PG Sonic WiFi', shortCode: 'B760MPG', category: 'motherboard' },
  {
    vendor: 'ASRock',
    model: 'B860M Steel Legend WiFi',
    shortCode: 'B860MSL',
    category: 'motherboard',
  },
  { vendor: 'ASRock', model: 'B860M Pro RS WiFi', shortCode: 'B860MPR', category: 'motherboard' },
  { vendor: 'ASRock', model: 'X670E Steel Legend', shortCode: 'X670ESL', category: 'motherboard' },
  { vendor: 'ASRock', model: 'X670E Pro RS', shortCode: 'X670EPR', category: 'motherboard' },
  { vendor: 'ASRock', model: 'X670E PG Lightning', shortCode: 'X670EPG', category: 'motherboard' },
  { vendor: 'ASRock', model: 'Z790 Pro RS', shortCode: 'Z790PRS', category: 'motherboard' },
  {
    vendor: 'ASRock',
    model: 'Z790 Steel Legend WiFi',
    shortCode: 'Z790SLW',
    category: 'motherboard',
  },
];

export const AUDIO_MODELS_CATALOG: readonly AudioCatalogEntry[] = [
  {
    vendor: 'Focusrite',
    model: 'Scarlett Solo 4th Gen',
    sinkPrefix: 'usb_focusrite_scarlett_solo_4g',
    description: 'Focusrite Scarlett Solo 4th Gen USB Audio',
  },
  {
    vendor: 'Focusrite',
    model: 'Scarlett 2i2 4th Gen',
    sinkPrefix: 'usb_focusrite_scarlett_2i2_4g',
    description: 'Focusrite Scarlett 2i2 4th Gen USB Audio',
  },
  {
    vendor: 'Focusrite',
    model: 'Scarlett 4i4 4th Gen',
    sinkPrefix: 'usb_focusrite_scarlett_4i4_4g',
    description: 'Focusrite Scarlett 4i4 4th Gen USB Audio',
  },
  {
    vendor: 'Behringer',
    model: 'U-PHORIA UMC202HD',
    sinkPrefix: 'usb_behringer_umc202hd',
    description: 'Behringer U-PHORIA UMC202HD 192k',
  },
  {
    vendor: 'Behringer',
    model: 'U-PHORIA UMC204HD',
    sinkPrefix: 'usb_behringer_umc204hd',
    description: 'Behringer U-PHORIA UMC204HD 192k',
  },
  {
    vendor: 'Behringer',
    model: 'U-PHORIA UMC404HD',
    sinkPrefix: 'usb_behringer_umc404hd',
    description: 'Behringer U-PHORIA UMC404HD 192k',
  },
  {
    vendor: 'Steinberg',
    model: 'UR22C',
    sinkPrefix: 'usb_steinberg_ur22c',
    description: 'Steinberg UR22C USB Audio',
  },
  {
    vendor: 'Steinberg',
    model: 'UR24C',
    sinkPrefix: 'usb_steinberg_ur24c',
    description: 'Steinberg UR24C USB Audio',
  },
  {
    vendor: 'Steinberg',
    model: 'UR44C',
    sinkPrefix: 'usb_steinberg_ur44c',
    description: 'Steinberg UR44C USB Audio',
  },
  {
    vendor: 'Yamaha',
    model: 'AG03MK2',
    sinkPrefix: 'usb_yamaha_ag03mk2',
    description: 'Yamaha AG03MK2 Live Streaming Mixer',
  },
  {
    vendor: 'Yamaha',
    model: 'AG06MK2',
    sinkPrefix: 'usb_yamaha_ag06mk2',
    description: 'Yamaha AG06MK2 Live Streaming Mixer',
  },
  {
    vendor: 'Yamaha',
    model: 'ZG01',
    sinkPrefix: 'usb_yamaha_zg01',
    description: 'Yamaha ZG01 Game Streaming Audio Mixer',
  },
];

export const DISPLAY_PRESETS: readonly DisplayIdentity[] = [
  {
    screenWidth: 1920,
    screenHeight: 1080,
    windowWidth: 1536,
    windowHeight: 920,
    pixelRatio: 1,
  },
  {
    screenWidth: 1920,
    screenHeight: 1200,
    windowWidth: 1560,
    windowHeight: 1020,
    pixelRatio: 1,
  },
  {
    screenWidth: 2560,
    screenHeight: 1440,
    windowWidth: 1728,
    windowHeight: 1080,
    pixelRatio: 2,
  },
  {
    screenWidth: 2560,
    screenHeight: 1600,
    windowWidth: 1680,
    windowHeight: 1080,
    pixelRatio: 2,
  },
  {
    screenWidth: 2880,
    screenHeight: 1800,
    windowWidth: 1760,
    windowHeight: 1120,
    pixelRatio: 2,
  },
  {
    screenWidth: 3840,
    screenHeight: 2160,
    windowWidth: 1920,
    windowHeight: 1180,
    pixelRatio: 1,
  },
];

export const BROWSER_EXTENSION_NAMES: readonly string[] = [
  'Tab Organizer',
  'Window Layout Helper',
  'Reading Ruler',
  'Page Notes Companion',
  'Focus Timer Bar',
  'Quick Bookmark Sorter',
  'Scroll Position Keeper',
  'Viewport Grid Overlay',
  'Plain Text Copier',
  'Tab Session Pin',
  'Clean Print Preview',
  'Citation Formatter',
  'Keyboard Tab Switcher',
  'Outline Sidebar Reader',
  'Timestamp Converter',
  'Color Contrast Checker',
  'Markdown Clip Helper',
  'Split Pane Resizer',
  'Link Path Preview',
  'Form Draft Saver',
  'PDF Zoom Preset',
  'Table Column Sorter',
  'Word Count Badge',
  'Dark Reader Toggle',
];

export const RESERVED_GUEST_USERS: ReadonlySet<string> = new Set([
  'root',
  'cage',
  'cage-browser',
  'claude',
  'ubuntu',
  'debian',
]);

export const GUEST_FIRST_NAMES: readonly string[] = [
  'alex',
  'ryan',
  'ethan',
  'noah',
  'liam',
  'lucas',
  'mason',
  'logan',
  'jacob',
  'owen',
  'caleb',
  'nathan',
  'isaac',
  'dylan',
  'luke',
  'jack',
  'julian',
  'levi',
  'mateo',
  'david',
  'daniel',
  'carter',
  'wyatt',
  'jayden',
  'henry',
  'sebastian',
  'samuel',
  'gabriel',
  'anthony',
  'andrew',
  'joshua',
  'thomas',
  'charles',
  'emma',
  'olivia',
  'ava',
  'sophia',
  'mia',
  'amelia',
  'harper',
  'evelyn',
  'abigail',
  'emily',
  'ella',
  'chloe',
  'grace',
  'victoria',
  'riley',
  'aria',
  'zoey',
  'nora',
  'lily',
  'hannah',
  'addison',
  'natalie',
  'lucy',
  'audrey',
  'maya',
  'elena',
  'sarah',
  'allison',
  'hailey',
  'benjamin',
  'nicholas',
];

export interface WebglParametersMap {
  readonly [0x8d57]: number; // MAX_SAMPLES
  readonly [0x0d33]: number; // MAX_TEXTURE_SIZE
  readonly [0x851c]: number; // MAX_CUBE_MAP_TEXTURE_SIZE
  readonly [0x84e8]: number; // MAX_RENDERBUFFER_SIZE
  readonly [0x8a30]: number; // MAX_UNIFORM_BLOCK_SIZE
  readonly [0x8dfd]: number; // MAX_VARYING_VECTORS
  readonly [0x8869]: number; // MAX_VERTEX_ATTRIBS
  readonly [0x8872]: number; // MAX_TEXTURE_IMAGE_UNITS
  readonly [0x8b4c]: number; // MAX_VERTEX_TEXTURE_IMAGE_UNITS
  readonly [0x8cdf]: number; // MAX_COLOR_ATTACHMENTS
  readonly [0x8824]: number; // MAX_DRAW_BUFFERS
  readonly [0x846e]: readonly [number, number]; // ALIASED_LINE_WIDTH_RANGE
  readonly [0x846d]: readonly [number, number]; // ALIASED_POINT_SIZE_RANGE
  readonly [pname: number]: number | readonly [number, number] | undefined;
}

export interface WebgpuLimitsTuple {
  readonly maxTextureDimension2D: number;
  readonly maxBufferSize: number;
  readonly maxStorageBufferBindingSize: number;
  readonly maxComputeInvocationsPerWorkgroup: number;
  readonly maxComputeWorkgroupSizeX: number;
}

export interface HardwareGpuMediaCodecs {
  readonly hardwareAv1Decode: boolean;
  readonly hardwareHevcDecode: boolean;
  readonly hardwareVp9Decode: boolean;
  readonly hardwareH264Encode: boolean;
}

export interface HardwareGpuTuple {
  readonly id: string;
  readonly osPersona: OsPersona;
  readonly webglVendor: string;
  readonly webglRenderer: string;
  readonly webgpuVendor: string;
  readonly webgpuArchitecture: string;
  readonly webgpuSubgroupMinSize: number;
  readonly webgpuSubgroupMaxSize: number;
  readonly webglParameters: WebglParametersMap;
  readonly webglExtensions: readonly string[];
  readonly webgpuFeatures: readonly string[];
  readonly webgpuLimits: WebgpuLimitsTuple;
  readonly mediaCodecs: HardwareGpuMediaCodecs;
}

const APPLE_SILICON_WEBGL_EXTENSIONS: readonly string[] = [
  'ANGLE_instanced_arrays',
  'EXT_blend_minmax',
  'EXT_clip_control',
  'EXT_color_buffer_float',
  'EXT_color_buffer_half_float',
  'EXT_conservative_depth',
  'EXT_depth_clamp',
  'EXT_disjoint_timer_query_webgl2',
  'EXT_float_blend',
  'EXT_frag_depth',
  'EXT_polygon_offset_clamp',
  'EXT_render_snorm',
  'EXT_sRGB',
  'EXT_shader_texture_lod',
  'EXT_texture_compression_bptc',
  'EXT_texture_compression_rgtc',
  'EXT_texture_filter_anisotropic',
  'EXT_texture_mirror_clamp_to_edge',
  'EXT_texture_norm16',
  'KHR_parallel_shader_compile',
  'NV_shader_noperspective_interpolation',
  'OES_draw_buffers_indexed',
  'OES_element_index_uint',
  'OES_fbo_render_mipmap',
  'OES_sample_variables',
  'OES_shader_multisample_interpolation',
  'OES_standard_derivatives',
  'OES_texture_float',
  'OES_texture_float_linear',
  'OES_texture_half_float',
  'OES_texture_half_float_linear',
  'OES_vertex_array_object',
  'OVR_multiview2',
  'WEBGL_blend_func_extended',
  'WEBGL_clip_cull_distance',
  'WEBGL_color_buffer_float',
  'WEBGL_compressed_texture_astc',
  'WEBGL_compressed_texture_etc',
  'WEBGL_compressed_texture_etc1',
  'WEBGL_compressed_texture_pvrtc',
  'WEBGL_compressed_texture_s3tc',
  'WEBGL_compressed_texture_s3tc_srgb',
  'WEBGL_debug_renderer_info',
  'WEBGL_debug_shaders',
  'WEBGL_depth_texture',
  'WEBGL_draw_buffers',
  'WEBGL_lose_context',
  'WEBGL_multi_draw',
  'WEBGL_polygon_mode',
  'WEBGL_provoking_vertex',
  'WEBGL_stencil_texturing',
  'WEBKIT_EXT_texture_filter_anisotropic',
  'WEBKIT_WEBGL_compressed_texture_pvrtc',
  'WEBKIT_WEBGL_compressed_texture_s3tc',
  'WEBKIT_WEBGL_depth_texture',
  'WEBKIT_WEBGL_lose_context',
];

const DESKTOP_X86_D3D11_WEBGL_EXTENSIONS: readonly string[] = [
  'ANGLE_instanced_arrays',
  'EXT_blend_minmax',
  'EXT_clip_control',
  'EXT_color_buffer_float',
  'EXT_color_buffer_half_float',
  'EXT_depth_clamp',
  'EXT_disjoint_timer_query_webgl2',
  'EXT_float_blend',
  'EXT_frag_depth',
  'EXT_polygon_offset_clamp',
  'EXT_render_snorm',
  'EXT_sRGB',
  'EXT_shader_texture_lod',
  'EXT_texture_compression_bptc',
  'EXT_texture_compression_rgtc',
  'EXT_texture_filter_anisotropic',
  'EXT_texture_mirror_clamp_to_edge',
  'EXT_texture_norm16',
  'KHR_parallel_shader_compile',
  'NV_shader_noperspective_interpolation',
  'OES_draw_buffers_indexed',
  'OES_element_index_uint',
  'OES_fbo_render_mipmap',
  'OES_sample_variables',
  'OES_shader_multisample_interpolation',
  'OES_standard_derivatives',
  'OES_texture_float',
  'OES_texture_float_linear',
  'OES_texture_half_float',
  'OES_texture_half_float_linear',
  'OES_vertex_array_object',
  'OVR_multiview2',
  'WEBGL_blend_func_extended',
  'WEBGL_clip_cull_distance',
  'WEBGL_color_buffer_float',
  'WEBGL_compressed_texture_s3tc',
  'WEBGL_compressed_texture_s3tc_srgb',
  'WEBGL_debug_renderer_info',
  'WEBGL_debug_shaders',
  'WEBGL_depth_texture',
  'WEBGL_draw_buffers',
  'WEBGL_lose_context',
  'WEBGL_multi_draw',
  'WEBGL_polygon_mode',
  'WEBGL_provoking_vertex',
  'WEBKIT_EXT_texture_filter_anisotropic',
  'WEBKIT_WEBGL_compressed_texture_s3tc',
  'WEBKIT_WEBGL_depth_texture',
  'WEBKIT_WEBGL_lose_context',
];

const LINUX_MESA_HW_WEBGL_EXTENSIONS: readonly string[] = [
  'ANGLE_instanced_arrays',
  'EXT_blend_minmax',
  'EXT_clip_control',
  'EXT_color_buffer_float',
  'EXT_color_buffer_half_float',
  'EXT_conservative_depth',
  'EXT_depth_clamp',
  'EXT_disjoint_timer_query_webgl2',
  'EXT_float_blend',
  'EXT_frag_depth',
  'EXT_polygon_offset_clamp',
  'EXT_render_snorm',
  'EXT_sRGB',
  'EXT_shader_texture_lod',
  'EXT_texture_compression_bptc',
  'EXT_texture_compression_rgtc',
  'EXT_texture_filter_anisotropic',
  'EXT_texture_mirror_clamp_to_edge',
  'EXT_texture_norm16',
  'KHR_parallel_shader_compile',
  'NV_shader_noperspective_interpolation',
  'OES_draw_buffers_indexed',
  'OES_element_index_uint',
  'OES_fbo_render_mipmap',
  'OES_sample_variables',
  'OES_shader_multisample_interpolation',
  'OES_standard_derivatives',
  'OES_texture_float',
  'OES_texture_float_linear',
  'OES_texture_half_float',
  'OES_texture_half_float_linear',
  'OES_vertex_array_object',
  'WEBGL_blend_func_extended',
  'WEBGL_clip_cull_distance',
  'WEBGL_color_buffer_float',
  'WEBGL_compressed_texture_etc',
  'WEBGL_compressed_texture_etc1',
  'WEBGL_compressed_texture_s3tc',
  'WEBGL_compressed_texture_s3tc_srgb',
  'WEBGL_debug_renderer_info',
  'WEBGL_debug_shaders',
  'WEBGL_depth_texture',
  'WEBGL_draw_buffers',
  'WEBGL_lose_context',
  'WEBGL_multi_draw',
  'WEBGL_polygon_mode',
  'WEBGL_provoking_vertex',
  'WEBKIT_EXT_texture_filter_anisotropic',
  'WEBKIT_WEBGL_compressed_texture_s3tc',
  'WEBKIT_WEBGL_depth_texture',
  'WEBKIT_WEBGL_lose_context',
];

const LINUX_LLVMPIPE_WEBGL_EXTENSIONS: readonly string[] = [
  'ANGLE_instanced_arrays',
  'EXT_blend_minmax',
  'EXT_clip_control',
  'EXT_color_buffer_float',
  'EXT_color_buffer_half_float',
  'EXT_depth_clamp',
  'EXT_float_blend',
  'EXT_frag_depth',
  'EXT_polygon_offset_clamp',
  'EXT_sRGB',
  'EXT_shader_texture_lod',
  'EXT_texture_compression_bptc',
  'EXT_texture_compression_rgtc',
  'EXT_texture_filter_anisotropic',
  'EXT_texture_mirror_clamp_to_edge',
  'KHR_parallel_shader_compile',
  'OES_draw_buffers_indexed',
  'OES_element_index_uint',
  'OES_fbo_render_mipmap',
  'OES_standard_derivatives',
  'OES_texture_float',
  'OES_texture_float_linear',
  'OES_texture_half_float',
  'OES_texture_half_float_linear',
  'OES_vertex_array_object',
  'WEBGL_color_buffer_float',
  'WEBGL_compressed_texture_s3tc',
  'WEBGL_compressed_texture_s3tc_srgb',
  'WEBGL_debug_renderer_info',
  'WEBGL_debug_shaders',
  'WEBGL_depth_texture',
  'WEBGL_draw_buffers',
  'WEBGL_lose_context',
  'WEBGL_multi_draw',
  'WEBKIT_EXT_texture_filter_anisotropic',
  'WEBKIT_WEBGL_compressed_texture_s3tc',
  'WEBKIT_WEBGL_depth_texture',
  'WEBKIT_WEBGL_lose_context',
];

const APPLE_SILICON_WEBGL_PARAMETERS: WebglParametersMap = {
  0x8d57: 4,
  0x0d33: 16384,
  0x851c: 16384,
  0x84e8: 16384,
  0x8a30: 65536,
  0x8dfd: 31,
  0x8869: 16,
  0x8872: 16,
  0x8b4c: 16,
  0x8cdf: 8,
  0x8824: 8,
  0x846e: [1, 1],
  0x846d: [1, 511],
};

const APPLE_SILICON_WEBGPU_FEATURES: readonly string[] = [
  'bgra8unorm-storage',
  'clip-distances',
  'depth-clip-control',
  'depth32float-stencil8',
  'dual-source-blending',
  'float32-filterable',
  'indirect-first-instance',
  'rg11b10ufloat-renderable',
  'shader-f16',
  'subgroups',
  'texture-compression-astc',
  'texture-compression-etc2',
  'timestamp-query',
];

const WINDOWS_DISCRETE_WEBGPU_FEATURES: readonly string[] = [
  'bgra8unorm-storage',
  'clip-distances',
  'depth-clip-control',
  'depth32float-stencil8',
  'dual-source-blending',
  'float32-filterable',
  'indirect-first-instance',
  'rg11b10ufloat-renderable',
  'shader-f16',
  'subgroups',
  'texture-compression-bc',
  'timestamp-query',
];

export const HARDWARE_GPU_TUPLES: readonly HardwareGpuTuple[] = [
  // macOS — Apple Silicon
  {
    id: 'macos-apple-m1',
    osPersona: 'macos',
    webglVendor: 'Google Inc. (Apple)',
    webglRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)',
    webgpuVendor: 'apple',
    webgpuArchitecture: 'metal-3',
    webgpuSubgroupMinSize: 4,
    webgpuSubgroupMaxSize: 64,
    webglParameters: APPLE_SILICON_WEBGL_PARAMETERS,
    webglExtensions: APPLE_SILICON_WEBGL_EXTENSIONS,
    webgpuFeatures: APPLE_SILICON_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 2147483648,
      maxStorageBufferBindingSize: 2147483644,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: false,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'macos-apple-m2-pro',
    osPersona: 'macos',
    webglVendor: 'Google Inc. (Apple)',
    webglRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)',
    webgpuVendor: 'apple',
    webgpuArchitecture: 'metal-3',
    webgpuSubgroupMinSize: 4,
    webgpuSubgroupMaxSize: 64,
    webglParameters: APPLE_SILICON_WEBGL_PARAMETERS,
    webglExtensions: APPLE_SILICON_WEBGL_EXTENSIONS,
    webgpuFeatures: APPLE_SILICON_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 4294967296,
      maxStorageBufferBindingSize: 4294967292,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: false,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'macos-apple-m3',
    osPersona: 'macos',
    webglVendor: 'Google Inc. (Apple)',
    webglRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)',
    webgpuVendor: 'apple',
    webgpuArchitecture: 'metal-3',
    webgpuSubgroupMinSize: 4,
    webgpuSubgroupMaxSize: 64,
    webglParameters: APPLE_SILICON_WEBGL_PARAMETERS,
    webglExtensions: APPLE_SILICON_WEBGL_EXTENSIONS,
    webgpuFeatures: APPLE_SILICON_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 4294967296,
      maxStorageBufferBindingSize: 4294967292,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'macos-apple-m4',
    osPersona: 'macos',
    webglVendor: 'Google Inc. (Apple)',
    webglRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)',
    webgpuVendor: 'apple',
    webgpuArchitecture: 'metal-3',
    webgpuSubgroupMinSize: 4,
    webgpuSubgroupMaxSize: 64,
    webglParameters: APPLE_SILICON_WEBGL_PARAMETERS,
    webglExtensions: APPLE_SILICON_WEBGL_EXTENSIONS,
    webgpuFeatures: APPLE_SILICON_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 4294967296,
      maxStorageBufferBindingSize: 4294967292,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },

  // Windows — Direct3D11 / Dawn D3D12
  {
    id: 'windows-nvidia-rtx-3060',
    osPersona: 'windows',
    webglVendor: 'Google Inc. (NVIDIA)',
    webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    webgpuVendor: 'nvidia',
    webgpuArchitecture: 'ampere',
    webgpuSubgroupMinSize: 32,
    webgpuSubgroupMaxSize: 32,
    webglParameters: {
      0x8d57: 8,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 30,
      0x8869: 16,
      0x8872: 16,
      0x8b4c: 16,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 1],
      0x846d: [1, 1024],
    },
    webglExtensions: DESKTOP_X86_D3D11_WEBGL_EXTENSIONS,
    webgpuFeatures: [
      'bgra8unorm-storage',
      'clip-distances',
      'depth-clip-control',
      'depth32float-stencil8',
      'dual-source-blending',
      'float32-filterable',
      'indirect-first-instance',
      'rg11b10ufloat-renderable',
      'subgroups',
      'texture-compression-bc',
      'timestamp-query',
    ],
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 2147483648,
      maxStorageBufferBindingSize: 2147483644,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'windows-nvidia-rtx-4060',
    osPersona: 'windows',
    webglVendor: 'Google Inc. (NVIDIA)',
    webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    webgpuVendor: 'nvidia',
    webgpuArchitecture: 'lovelace',
    webgpuSubgroupMinSize: 32,
    webgpuSubgroupMaxSize: 32,
    webglParameters: {
      0x8d57: 8,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 30,
      0x8869: 16,
      0x8872: 16,
      0x8b4c: 16,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 1],
      0x846d: [1, 1024],
    },
    webglExtensions: DESKTOP_X86_D3D11_WEBGL_EXTENSIONS,
    webgpuFeatures: WINDOWS_DISCRETE_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 4294967296,
      maxStorageBufferBindingSize: 4294967292,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'windows-intel-iris-xe',
    osPersona: 'windows',
    webglVendor: 'Google Inc. (Intel)',
    webglRenderer: 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)',
    webgpuVendor: 'intel',
    webgpuArchitecture: 'gen-12lp',
    webgpuSubgroupMinSize: 8,
    webgpuSubgroupMaxSize: 32,
    webglParameters: {
      0x8d57: 16,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 30,
      0x8869: 16,
      0x8872: 16,
      0x8b4c: 16,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 1],
      0x846d: [1, 1024],
    },
    webglExtensions: DESKTOP_X86_D3D11_WEBGL_EXTENSIONS,
    webgpuFeatures: WINDOWS_DISCRETE_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 2147483648,
      maxStorageBufferBindingSize: 1073741824,
      maxComputeInvocationsPerWorkgroup: 512,
      maxComputeWorkgroupSizeX: 512,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'windows-amd-rx-7600',
    osPersona: 'windows',
    webglVendor: 'Google Inc. (AMD)',
    webglRenderer: 'ANGLE (AMD, AMD Radeon RX 7600 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    webgpuVendor: 'amd',
    webgpuArchitecture: 'rdna-3',
    webgpuSubgroupMinSize: 32,
    webgpuSubgroupMaxSize: 64,
    webglParameters: {
      0x8d57: 8,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 30,
      0x8869: 16,
      0x8872: 16,
      0x8b4c: 16,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 1],
      0x846d: [1, 1024],
    },
    webglExtensions: DESKTOP_X86_D3D11_WEBGL_EXTENSIONS,
    webgpuFeatures: WINDOWS_DISCRETE_WEBGPU_FEATURES,
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 2147483648,
      maxStorageBufferBindingSize: 2147483644,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },

  // Linux — Mesa OpenGL / Vulkan
  {
    id: 'linux-mesa-intel-uhd-770',
    osPersona: 'linux',
    webglVendor: 'Google Inc. (Intel)',
    webglRenderer: 'ANGLE (Intel, Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6)',
    webgpuVendor: 'intel',
    webgpuArchitecture: 'gen-12lp',
    webgpuSubgroupMinSize: 8,
    webgpuSubgroupMaxSize: 32,
    webglParameters: {
      0x8d57: 16,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 32,
      0x8869: 16,
      0x8872: 32,
      0x8b4c: 32,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 7.375],
      0x846d: [1, 255],
    },
    webglExtensions: LINUX_MESA_HW_WEBGL_EXTENSIONS,
    webgpuFeatures: [
      'bgra8unorm-storage',
      'depth-clip-control',
      'depth32float-stencil8',
      'float32-filterable',
      'indirect-first-instance',
      'rg11b10ufloat-renderable',
      'shader-f16',
      'subgroups',
      'texture-compression-bc',
      'texture-compression-etc2',
      'timestamp-query',
    ],
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 2147483648,
      maxStorageBufferBindingSize: 1073741824,
      maxComputeInvocationsPerWorkgroup: 512,
      maxComputeWorkgroupSizeX: 512,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'linux-amd-rx-6600',
    osPersona: 'linux',
    webglVendor: 'Google Inc. (AMD)',
    webglRenderer: 'ANGLE (AMD, AMD Radeon RX 6600 (radeonsi, navi23, LLVM 17.0.6), OpenGL 4.6)',
    webgpuVendor: 'amd',
    webgpuArchitecture: 'rdna-2',
    webgpuSubgroupMinSize: 32,
    webgpuSubgroupMaxSize: 64,
    webglParameters: {
      0x8d57: 8,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 32,
      0x8869: 16,
      0x8872: 32,
      0x8b4c: 32,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 2048],
      0x846d: [1, 2048],
    },
    webglExtensions: LINUX_MESA_HW_WEBGL_EXTENSIONS,
    webgpuFeatures: [
      'bgra8unorm-storage',
      'depth-clip-control',
      'depth32float-stencil8',
      'float32-filterable',
      'indirect-first-instance',
      'rg11b10ufloat-renderable',
      'shader-f16',
      'subgroups',
      'texture-compression-bc',
      'timestamp-query',
    ],
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 2147483648,
      maxStorageBufferBindingSize: 2147483644,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: true,
      hardwareHevcDecode: true,
      hardwareVp9Decode: true,
      hardwareH264Encode: true,
    },
  },
  {
    id: 'linux-mesa-llvmpipe',
    osPersona: 'linux',
    webglVendor: 'Google Inc. (Mesa)',
    webglRenderer: 'ANGLE (Mesa, Mesa llvmpipe (LLVM 17.0.6, 256 bits), OpenGL 4.5)',
    webgpuVendor: 'mesa',
    webgpuArchitecture: 'llvmpipe',
    webgpuSubgroupMinSize: 8,
    webgpuSubgroupMaxSize: 8,
    webglParameters: {
      0x8d57: 4,
      0x0d33: 16384,
      0x851c: 16384,
      0x84e8: 16384,
      0x8a30: 65536,
      0x8dfd: 32,
      0x8869: 16,
      0x8872: 32,
      0x8b4c: 32,
      0x8cdf: 8,
      0x8824: 8,
      0x846e: [1, 255],
      0x846d: [1, 255],
    },
    webglExtensions: LINUX_LLVMPIPE_WEBGL_EXTENSIONS,
    webgpuFeatures: [
      'bgra8unorm-storage',
      'depth-clip-control',
      'depth32float-stencil8',
      'float32-filterable',
      'indirect-first-instance',
      'rg11b10ufloat-renderable',
      'texture-compression-bc',
    ],
    webgpuLimits: {
      maxTextureDimension2D: 16384,
      maxBufferSize: 1073741824,
      maxStorageBufferBindingSize: 134217728,
      maxComputeInvocationsPerWorkgroup: 1024,
      maxComputeWorkgroupSizeX: 1024,
    },
    mediaCodecs: {
      hardwareAv1Decode: false,
      hardwareHevcDecode: false,
      hardwareVp9Decode: false,
      hardwareH264Encode: false,
    },
  },
];

export const OS_STANDARD_FONTS_BY_PERSONA: Readonly<Record<OsPersona, readonly string[]>> = {
  macos: [
    '-apple-system',
    'BlinkMacSystemFont',
    'American Typewriter',
    'Andale Mono',
    'Apple Chancery',
    'Apple Color Emoji',
    'Apple SD Gothic Neo',
    'AppleGothic',
    'AppleMyungjo',
    'Arial',
    'Arial Black',
    'Arial Narrow',
    'Arial Rounded MT Bold',
    'Avenir',
    'Avenir Next',
    'Avenir Next Condensed',
    'Baskerville',
    'Big Caslon',
    'Brush Script MT',
    'Chalkboard',
    'Chalkboard SE',
    'Charter',
    'Cochin',
    'Comic Sans MS',
    'Copperplate',
    'Courier',
    'Courier New',
    'Didot',
    'Futura',
    'Geneva',
    'Georgia',
    'Gill Sans',
    'Helvetica',
    'Helvetica Neue',
    'Herculanum',
    'Hiragino Maru Gothic ProN',
    'Hiragino Mincho ProN',
    'Hiragino Sans',
    'Hoefler Text',
    'Impact',
    'Lucida Grande',
    'Luminari',
    'Marker Felt',
    'Menlo',
    'Monaco',
    'Noteworthy',
    'Optima',
    'Palatino',
    'Papyrus',
    'Phosphate',
    'PingFang HK',
    'PingFang SC',
    'PingFang TC',
    'PT Mono',
    'PT Sans',
    'PT Serif',
    'Rockwell',
    'Savoye LET',
    'SF Mono',
    'SF Pro',
    'SF Pro Display',
    'SF Pro Text',
    'SignPainter',
    'Skia',
    'Snell Roundhand',
    'STSong',
    'System Font',
    'Tahoma',
    'Times',
    'Times New Roman',
    'Trattatello',
    'Trebuchet MS',
    'Verdana',
    'Zapfino',
  ],
  windows: [
    'Arial',
    'Arial Black',
    'Bahnschrift',
    'Calibri',
    'Cambria',
    'Cambria Math',
    'Candara',
    'Comic Sans MS',
    'Consolas',
    'Constantia',
    'Corbel',
    'Courier New',
    'Ebrima',
    'Franklin Gothic Medium',
    'Gabriola',
    'Gadugi',
    'Georgia',
    'HoloLens MDL2 Assets',
    'Impact',
    'Ink Free',
    'Javanese Text',
    'Leelawadee UI',
    'Lucida Console',
    'Lucida Sans Unicode',
    'Malgun Gothic',
    'Marlett',
    'Microsoft Himalaya',
    'Microsoft JhengHei',
    'Microsoft New Tai Lue',
    'Microsoft PhagsPa',
    'Microsoft Sans Serif',
    'Microsoft Tai Le',
    'Microsoft YaHei',
    'Microsoft Yi Baiti',
    'MingLiU-ExtB',
    'Mongolian Baiti',
    'MS Gothic',
    'MS PGothic',
    'MS UI Gothic',
    'MV Boli',
    'Myanmar Text',
    'Nirmala UI',
    'Palatino Linotype',
    'PMingLiU-ExtB',
    'Segoe Fluent Icons',
    'Segoe MDL2 Assets',
    'Segoe Print',
    'Segoe Script',
    'Segoe UI',
    'Segoe UI Emoji',
    'Segoe UI Historic',
    'Segoe UI Symbol',
    'Segoe UI Variable',
    'SimSun',
    'Sitka Banner',
    'Sitka Display',
    'Sitka Heading',
    'Sitka Small',
    'Sitka Text',
    'Sylfaen',
    'Symbol',
    'Tahoma',
    'Times New Roman',
    'Trebuchet MS',
    'Verdana',
    'Webdings',
    'Wingdings',
    'Yu Gothic',
  ],
  linux: [
    'Cantarell',
    'DejaVu Math TeX Gyre',
    'DejaVu Sans',
    'DejaVu Sans Condensed',
    'DejaVu Sans Mono',
    'DejaVu Serif',
    'DejaVu Serif Condensed',
    'Droid Sans Fallback',
    'FreeMono',
    'FreeSans',
    'FreeSerif',
    'Liberation Mono',
    'Liberation Sans',
    'Liberation Sans Narrow',
    'Liberation Serif',
    'Nimbus Mono PS',
    'Nimbus Roman',
    'Nimbus Sans',
    'Nimbus Sans Narrow',
    'Noto Color Emoji',
    'Noto Mono',
    'Noto Sans',
    'Noto Sans CJK JP',
    'Noto Sans CJK KR',
    'Noto Sans CJK SC',
    'Noto Sans CJK TC',
    'Noto Sans Mono',
    'Noto Serif',
    'Ubuntu',
    'Ubuntu Condensed',
    'Ubuntu Mono',
    'URW Bookman',
    'URW Gothic',
  ],
};

export const COMMON_OPTIONAL_FONTS_POOL: readonly string[] = [
  'Inter',
  'Roboto',
  'Roboto Mono',
  'Open Sans',
  'Lato',
  'Montserrat',
  'Source Sans 3',
  'Source Code Pro',
  'Poppins',
  'Raleway',
  'Nunito',
  'Work Sans',
  'DM Sans',
  'IBM Plex Sans',
  'IBM Plex Mono',
  'Fira Sans',
  'Merriweather',
  'Playfair Display',
  'Oswald',
  'PT Sans Caption',
  'Rubik',
  'Karla',
  'Manrope',
  'Lora',
];

export const OS_PLATFORM_VERSIONS_BY_PERSONA: Readonly<Record<OsPersona, readonly string[]>> = {
  macos: ['15.2.0', '15.3.1', '15.4.0', '15.4.1', '15.5.0'],
  windows: ['15.0.0', '19.0.0'],
  linux: ['6.8.0', '6.11.0', '6.12.0'],
};

export const SAFE_DEVICE_MEMORY_BUCKETS = [4, 8] as const;

export type SafeDesktopDeviceMemoryGb = (typeof SAFE_DEVICE_MEMORY_BUCKETS)[number];
export type W3cDeviceMemoryGb = 0.25 | 0.5 | 1 | 2 | 4 | 8;

export interface PersonaArchitectureInfo {
  readonly architecture: 'arm' | 'x86';
  readonly bitness: '64';
  readonly model: string;
}

/**
 * Deterministically resolves a realistic 2026 Client-Hints `platformVersion`
 * string for `(osPersona, seed)` without invoking `Math.random()`.
 */
export function resolvePersonaPlatformVersion(osPersona: OsPersona, seed: string): string {
  const validatedPersona = OsPersonaSchema.parse(osPersona);
  const normalizedSeed = seed.trim().toLowerCase();
  const versions = OS_PLATFORM_VERSIONS_BY_PERSONA[validatedPersona];
  const digest = createHash('sha256')
    .update(`claudedeck:platform-version:v1:${validatedPersona}:${normalizedSeed}`)
    .digest();
  const index = digest.readUInt32BE(0) % versions.length;
  const selected = versions[index];
  if (selected === undefined) {
    throw new Error(`No platform versions configured for osPersona "${validatedPersona}"`);
  }
  return selected;
}

/**
 * Deterministically derives Client-Hints CPU architecture metadata purely from
 * the profile's `osPersona` and optional `HardwareGpuTuple` — never inspecting
 * host `process.arch` or `process.platform`.
 */
export function resolvePersonaArchitecture(
  osPersona: OsPersona,
  hardwareGpuTuple?: HardwareGpuTuple,
): PersonaArchitectureInfo {
  const validatedPersona = OsPersonaSchema.parse(osPersona);

  if (hardwareGpuTuple) {
    const gpuVendorLower = hardwareGpuTuple.webgpuVendor.trim().toLowerCase();
    const gpuArchLower = hardwareGpuTuple.webgpuArchitecture.trim().toLowerCase();
    const glRenderer = hardwareGpuTuple.webglRenderer;

    const isAppleOrArmGpu =
      gpuVendorLower === 'apple' ||
      gpuVendorLower === 'arm' ||
      gpuVendorLower === 'qualcomm' ||
      gpuArchLower.includes('metal') ||
      /\bapple\s*m\d/i.test(glRenderer);

    if (isAppleOrArmGpu) {
      return { architecture: 'arm', bitness: '64', model: '' };
    }

    const isX86Gpu =
      gpuVendorLower === 'intel' ||
      gpuVendorLower === 'amd' ||
      gpuVendorLower === 'nvidia' ||
      gpuVendorLower === 'mesa' ||
      /\b(?:intel|amd|radeon|nvidia|geforce|direct3d|d3d11|mesa|llvmpipe)\b/i.test(glRenderer);

    if (isX86Gpu) {
      return { architecture: 'x86', bitness: '64', model: '' };
    }
  }

  return {
    architecture: validatedPersona === 'macos' ? 'arm' : 'x86',
    bitness: '64',
    model: '',
  };
}

/**
 * Clamps any positive finite memory value strictly to the W3C Device Memory
 * specification buckets `{0.25, 0.5, 1, 2, 4, 8}` (capped at `<= 8`, never `16`).
 */
export function clampW3cDeviceMemory(memoryGb: number): W3cDeviceMemoryGb {
  if (!Number.isFinite(memoryGb) || memoryGb <= 0) {
    throw new RangeError(`memoryGb must be a positive number (received ${memoryGb})`);
  }
  if (memoryGb <= 0.25) return 0.25;
  if (memoryGb <= 0.5) return 0.5;
  if (memoryGb <= 1) return 1;
  if (memoryGb <= 2) return 2;
  if (memoryGb <= 4) return 4;
  return 8;
}

/**
 * Deterministically resolves a W3C-safe `navigator.deviceMemory` value
 * strictly `<= 8` (default buckets `[4, 8]`, never `16`).
 */
export function resolveSafeDeviceMemory(
  seed: string,
  explicitMemoryGb?: number,
): W3cDeviceMemoryGb {
  if (explicitMemoryGb !== undefined) {
    return clampW3cDeviceMemory(explicitMemoryGb);
  }
  const normalizedSeed = seed.trim().toLowerCase();
  const digest = createHash('sha256')
    .update(`claudedeck:device-memory:v1:${normalizedSeed}`)
    .digest();
  const index = digest.readUInt32BE(0) % SAFE_DEVICE_MEMORY_BUCKETS.length;
  return SAFE_DEVICE_MEMORY_BUCKETS[index] ?? 8;
}
