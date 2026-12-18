declare module 'asciinema-player' {
  export interface PlayerInstance {
    play: () => Promise<void> | void
    pause: () => void
    seek: (time: number) => Promise<void> | void
    getCurrentTime: () => Promise<number>
    getDuration: () => Promise<number>
    dispose: () => void
  }

  export interface PlayerOptions {
    cols?: number
    rows?: number
    autoPlay?: boolean
    preload?: boolean
    loop?: boolean
    startAt?: number | string
    speed?: number
    idleTimeLimit?: number
    theme?: string
    fit?: 'width' | 'height' | 'both' | false
    controls?: boolean | 'auto'
    terminalFontFamily?: string
    terminalFontSize?: string
  }

  export function create(
    src: string | { data: string } | Record<string, unknown>,
    container: HTMLElement,
    options?: PlayerOptions
  ): PlayerInstance
}
