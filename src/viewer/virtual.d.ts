declare module 'virtual:landscape' {
  import type { Analysis } from '../model/types';
  const analysis: Analysis & { files: string[] };
  export default analysis;
}
