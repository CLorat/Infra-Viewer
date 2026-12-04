declare module 'virtual:landscape' {
  import type { SourceFile } from '../model/resolve';
  import type { Analysis } from '../model/types';
  const analysis: Analysis & { files: string[]; sources: SourceFile[] };
  export default analysis;
}
