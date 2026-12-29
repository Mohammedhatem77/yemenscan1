import React from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { useLanguage } from '../../i18n';

interface ConfirmModalProps {
  isOpen: boolean;
  title: string;
  message: string;
  onConfirm: () => void;
  onCancel: () => void;
  danger?: boolean;
  confirmLabel?: string;
}

export const ConfirmModal: React.FC<ConfirmModalProps> = ({
  isOpen,
  title,
  message,
  onConfirm,
  onCancel,
  danger = true,
  confirmLabel,
}) => {
  const { tr } = useLanguage();
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="w-full max-w-md bg-[#111827] border border-[#1E293B] rounded-xl shadow-2xl overflow-hidden"
      >
        <div className="px-4 py-3.5 border-b border-[#1E293B] flex items-center justify-between bg-[#0D1321]">
          <div className="flex items-center gap-2 text-sm font-bold text-white">
            <AlertTriangle
              className={`w-4 h-4 shrink-0 ${danger ? 'text-[#EF4444]' : 'text-[#3B82F6]'}`}
            />
            <span>{title}</span>
          </div>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Close confirmation modal"
            className="p-1 text-slate-400 hover:text-white hover:bg-[#162033] rounded-md transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-4 text-xs text-slate-300 leading-relaxed">{message}</div>
        <div className="px-4 py-3 border-t border-[#1E293B] bg-[#0D1321] flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-1.5 text-xs font-semibold text-slate-300 bg-[#111827] border border-[#1E293B] rounded-md hover:bg-[#162033] hover:text-white transition-colors"
          >
            {tr('Cancel', 'إلغاء')}
          </button>
          <button
            type="button"
            onClick={() => {
              onConfirm();
              onCancel();
            }}
            className={`px-4 py-1.5 text-xs font-semibold text-white rounded-md transition-colors ${
              danger
                ? 'bg-[#EF4444] hover:bg-[#DC2626]'
                : 'bg-[#3B82F6] hover:bg-[#2563EB]'
            }`}
          >
            {confirmLabel || tr('Confirm', 'تأكيد')}
          </button>
        </div>
      </div>
    </div>
  );
};
