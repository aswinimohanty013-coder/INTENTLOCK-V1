import React from 'react';
import {AlertTriangle, RotateCcw} from 'lucide-react';

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<{children: React.ReactNode}, State> {
  state: State = {hasError: false, error: null};

  static getDerivedStateFromError(error: Error): State {
    return {hasError: true, error};
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-void p-6 text-regolith">
          <div className="brackets max-w-md bg-void-2 p-8 text-center text-white/25">
            <div className="text-regolith">
              <AlertTriangle className="mx-auto mb-4 size-8 text-rose-300" />
              <h1 className="font-display text-[1.125rem] tracking-[0.1em] text-white uppercase">Unexpected UI Error</h1>
              <p className="mt-3 font-mono text-[0.75rem] text-dust">{this.state.error?.message}</p>
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="mt-6 inline-flex items-center gap-2 rounded-[4px] bg-white px-5 py-2.5 font-mono text-label text-void uppercase hover:bg-earth"
              >
                <RotateCcw className="size-3.5" />
                Reload
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
