import {CheckCircle2, Info, X, XCircle} from 'lucide-react';

export interface ToastItem {
  id: string;
  type: 'success' | 'error' | 'info';
  message: string;
}

export function ToastContainer({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}) {
  if (!toasts.length) return null;
  return (
    <div className="fixed right-5 bottom-5 z-50 flex flex-col gap-2">
      {toasts.map((t) => {
        const icon =
          t.type === 'success' ? (
            <CheckCircle2 className="size-4 shrink-0 text-earth" />
          ) : t.type === 'error' ? (
            <XCircle className="size-4 shrink-0 text-rose-300" />
          ) : (
            <Info className="size-4 shrink-0 text-sunlit" />
          );
        const ring =
          t.type === 'success'
            ? 'ring-earth/35'
            : t.type === 'error'
            ? 'ring-rose-300/35'
            : 'ring-sunlit/30';
        return (
          <div
            key={t.id}
            className={`flex max-w-sm items-center gap-3 rounded-[4px] bg-void-2/95 px-4 py-3 text-[0.8125rem] text-white shadow-2xl ring-1 backdrop-blur ${ring}`}
          >
            {icon}
            <span className="flex-1 leading-snug">{t.message}</span>
            <button type="button" onClick={() => onDismiss(t.id)} aria-label="Dismiss" className="text-dust hover:text-white">
              <X className="size-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
