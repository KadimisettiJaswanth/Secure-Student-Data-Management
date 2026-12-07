export const APP_NAME = 'Student Records Portal';

export const ROLES = {
  ADMIN: 'admin',
  FACULTY: 'faculty',
  ADVISOR: 'advisor',
  EXAM_CELL: 'exam_cell',
  STUDENT: 'student',
};

export const RECORD_TYPES = {
  MARKS: 'marks',
  ATTENDANCE: 'attendance',
  PERSONAL: 'personal',
};

export const ROLE_LABELS = {
  admin: 'Administrator',
  faculty: 'Faculty',
  advisor: 'Advisor',
  exam_cell: 'Exam Cell',
  student: 'Student',
};

export const SENSITIVITY_LEVELS = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
};

export const DECISIONS = {
  ALLOW: 'allow',
  STEP_UP: 'step_up',
  DENY: 'deny',
};

// In development, requests go through the Vite proxy (vite.config.js), so the browser only
// talks to its own origin and CORS never gets in the way. Set VITE_API_URL for production builds.
export const API_BASE_URL = import.meta.env.VITE_API_URL || '/api';
